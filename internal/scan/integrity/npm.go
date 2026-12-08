package integrity

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/npm"
)

// NPMMaterial is the registry dist metadata of one version plus the pinned registry keys.
type NPMMaterial struct {
	Integrity   string // SRI, dist.integrity
	Signatures  []npm.Signature
	Keys        []npm.RegistryKey
	PublishedAt *time.Time // key expiry is judged at this time, else now
}

var errUnknownKey = errors.New("registry signature key not among stored keys")

func (s *Scanner) npm(ctx context.Context, a core.Artifact, sums map[string]hashes, rep *report) error {
	loc := a.Version.Ref.String()
	if s.cfg.Source == nil {
		rep.gap(loc, "no material source configured")
		return nil
	}
	m, err := s.cfg.Source.NPM(ctx, a.Version)
	if err != nil {
		return rep.fromSource(loc, err)
	}
	if m.Integrity == "" || len(m.Signatures) == 0 || len(m.Keys) == 0 {
		rep.gap(loc, "SRI integrity, registry signatures or registry keys not stored")
		return nil
	}
	var tgz *core.VersionFile
	for i, f := range a.Files {
		if strings.HasSuffix(f.Path, ".tgz") || strings.HasSuffix(f.Path, ".tar.gz") {
			tgz = &a.Files[i]
			break
		}
	}
	if tgz == nil {
		return fmt.Errorf("%w: no npm tarball in artifact", core.ErrInvalid)
	}
	want, err := sha512FromSRI(m.Integrity)
	if err != nil {
		rep.fail(RuleChecksum, tgz.Path, "%v", err)
	} else if h, ok := sums[tgz.Path]; ok && h.sha512 != hex.EncodeToString(want) {
		rep.fail(RuleChecksum, tgz.Path, "bytes sha512 %s differ from SRI integrity", h.sha512)
	}
	kr, err := newKeyring(m.Keys)
	if err != nil {
		rep.fail(RuleSig, loc, "%v", err)
		return nil
	}
	at := s.cfg.Now()
	if m.PublishedAt != nil {
		at = *m.PublishedAt
	}
	switch err := kr.verify(a.Version.Ref.Name, a.Version.Name, m.Integrity, m.Signatures, at); {
	case errors.Is(err, errUnknownKey):
		rep.gap(loc, "%v", err)
	case err != nil:
		rep.fail(RuleSig, loc, "%v", err)
	}
	return nil
}

type keyring map[string]ringKey

type ringKey struct {
	pub     *ecdsa.PublicKey
	expires *time.Time
}

func newKeyring(keys []npm.RegistryKey) (keyring, error) {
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
		kr[k.KeyID] = ringKey{ec, k.Expires}
	}
	return kr, nil
}

func (kr keyring) verify(name, version, integrity string, sigs []npm.Signature, at time.Time) error {
	digest := sha256.Sum256([]byte(name + "@" + version + ":" + integrity))
	for _, s := range sigs {
		k, ok := kr[s.KeyID]
		if !ok {
			return fmt.Errorf("%w: %s", errUnknownKey, s.KeyID)
		}
		if k.expires != nil && !at.Before(*k.expires) {
			return fmt.Errorf("key %s expired %s", s.KeyID, k.expires.Format(time.RFC3339))
		}
		raw, err := base64.StdEncoding.DecodeString(s.Sig)
		if err != nil || !ecdsa.VerifyASN1(k.pub, digest[:], raw) {
			return fmt.Errorf("signature by key %s does not verify", s.KeyID)
		}
	}
	return nil
}

func sha512FromSRI(sri string) ([]byte, error) {
	for _, f := range strings.Fields(sri) {
		enc, ok := strings.CutPrefix(f, "sha512-")
		if !ok {
			continue
		}
		enc, _, _ = strings.Cut(enc, "?")
		b, err := base64.StdEncoding.DecodeString(enc)
		if err != nil || len(b) != sha512.Size {
			return nil, errors.New("malformed sha512 integrity")
		}
		return b, nil
	}
	return nil, errors.New("no sha512 integrity")
}
