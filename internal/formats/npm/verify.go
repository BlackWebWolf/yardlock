package npm

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"strings"
	"time"
)

var (
	ErrIntegrity  = errors.New("npm tarball integrity mismatch")
	ErrSignature  = errors.New("npm registry signature invalid")
	ErrUnknownKey = errors.New("npm registry signature key unknown")
)

// RegistryKey is one pinned npm registry signing key as published at /-/npm/v1/keys.
type RegistryKey struct {
	KeyID string `json:"keyid"`
	// Key is the base64 DER SubjectPublicKeyInfo of an ECDSA P-256 key.
	Key     string     `json:"key"`
	Expires *time.Time `json:"expires"`
}

type Signature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

// ParseKeys decodes a /-/npm/v1/keys response.
func ParseKeys(body []byte) ([]RegistryKey, error) {
	var doc struct {
		Keys []RegistryKey `json:"keys"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("npm keys: %w", err)
	}
	return doc.Keys, nil
}

// VerifySignatures checks every signature over "name@version:integrity" against keys;
// a key counts as expired when its expiry is not after at.
func VerifySignatures(keys []RegistryKey, name, version, integrity string, sigs []Signature, at time.Time) error {
	kr, err := newKeyring(keys)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrSignature, err)
	}
	return kr.verify(name, version, integrity, sigs, at)
}

type keyring map[string]parsedKey

type parsedKey struct {
	pub     *ecdsa.PublicKey
	expires *time.Time
}

func newKeyring(keys []RegistryKey) (keyring, error) {
	kr := keyring{}
	for _, k := range keys {
		der, err := base64.StdEncoding.DecodeString(k.Key)
		if err != nil {
			return nil, fmt.Errorf("npm key %s: %w", k.KeyID, err)
		}
		pub, err := x509.ParsePKIXPublicKey(der)
		if err != nil {
			return nil, fmt.Errorf("npm key %s: %w", k.KeyID, err)
		}
		ec, ok := pub.(*ecdsa.PublicKey)
		if !ok || ec.Curve != elliptic.P256() {
			return nil, fmt.Errorf("npm key %s: not an ECDSA P-256 key", k.KeyID)
		}
		kr[k.KeyID] = parsedKey{pub: ec, expires: k.Expires}
	}
	return kr, nil
}

// verify checks every signature over "name@version:integrity". A key counts as
// expired when its expiry is not after at (publish time, else now).
func (kr keyring) verify(name, version, integrity string, sigs []Signature, at time.Time) error {
	if len(sigs) == 0 {
		return fmt.Errorf("%w: %s@%s has no signatures", ErrSignature, name, version)
	}
	digest := sha256.Sum256([]byte(name + "@" + version + ":" + integrity))
	for _, s := range sigs {
		k, ok := kr[s.KeyID]
		if !ok {
			return fmt.Errorf("%w: %s", ErrUnknownKey, s.KeyID)
		}
		if k.expires != nil && !at.Before(*k.expires) {
			return fmt.Errorf("%w: key %s expired %s", ErrSignature, s.KeyID, k.expires.Format(time.RFC3339))
		}
		raw, err := base64.StdEncoding.DecodeString(s.Sig)
		if err != nil || !ecdsa.VerifyASN1(k.pub, digest[:], raw) {
			return fmt.Errorf("%w: %s@%s key %s", ErrSignature, name, version, s.KeyID)
		}
	}
	return nil
}

// SHA512FromSRI returns the sha512 digest an SRI string asserts.
func SHA512FromSRI(sri string) ([]byte, error) {
	for _, f := range strings.Fields(sri) {
		enc, ok := strings.CutPrefix(f, "sha512-")
		if !ok {
			continue
		}
		enc, _, _ = strings.Cut(enc, "?")
		b, err := base64.StdEncoding.DecodeString(enc)
		if err != nil || len(b) != sha512.Size {
			return nil, fmt.Errorf("%w: malformed sha512 integrity", ErrIntegrity)
		}
		return b, nil
	}
	return nil, fmt.Errorf("%w: no sha512 integrity", ErrIntegrity)
}

type sriKey struct{}

// integrityTransport makes a response body fail at EOF unless its sha512
// matches the digest carried in the request context.
type integrityTransport struct{ base http.RoundTripper }

func (t integrityTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	want, ok := req.Context().Value(sriKey{}).([]byte)
	if err != nil || !ok || resp.StatusCode != http.StatusOK {
		return resp, err
	}
	resp.Body = &sriBody{rc: resp.Body, h: sha512.New(), want: want}
	return resp, nil
}

type sriBody struct {
	rc   io.ReadCloser
	h    hash.Hash
	want []byte
}

func (b *sriBody) Read(p []byte) (int, error) {
	n, err := b.rc.Read(p)
	b.h.Write(p[:n])
	if err == io.EOF && subtle.ConstantTimeCompare(b.h.Sum(nil), b.want) != 1 {
		return n, ErrIntegrity
	}
	return n, err
}

func (b *sriBody) Close() error { return b.rc.Close() }
