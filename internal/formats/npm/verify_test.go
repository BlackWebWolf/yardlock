package npm

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func newKey(t *testing.T, id string, expires *time.Time) (*ecdsa.PrivateKey, RegistryKey) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return priv, RegistryKey{KeyID: id, Key: base64.StdEncoding.EncodeToString(der), Expires: expires}
}

func sign(t *testing.T, priv *ecdsa.PrivateKey, id, msg string) Signature {
	t.Helper()
	d := sha256.Sum256([]byte(msg))
	sig, err := ecdsa.SignASN1(rand.Reader, priv, d[:])
	if err != nil {
		t.Fatal(err)
	}
	return Signature{KeyID: id, Sig: base64.StdEncoding.EncodeToString(sig)}
}

func TestSignatureVerification(t *testing.T) {
	now := time.Now()
	expired := now.Add(-time.Hour)
	priv, pub := newKey(t, "SHA256:good", nil)
	oldPriv, oldPub := newKey(t, "SHA256:old", &expired)
	imposter, _ := newKey(t, "x", nil)
	kr, err := newKeyring([]RegistryKey{pub, oldPub})
	if err != nil {
		t.Fatal(err)
	}
	const msg = "left-pad@1.3.0:sha512-abc"
	good := sign(t, priv, "SHA256:good", msg)

	cases := []struct {
		name string
		sigs []Signature
		want error
	}{
		{"valid", []Signature{good}, nil},
		{"wrong message", []Signature{sign(t, priv, "SHA256:good", "left-pad@1.3.0:sha512-xyz")}, ErrSignature},
		{"wrong key material", []Signature{sign(t, imposter, "SHA256:good", msg)}, ErrSignature},
		{"unknown keyid", []Signature{sign(t, priv, "SHA256:nope", msg)}, ErrUnknownKey},
		{"unknown alongside valid", []Signature{good, sign(t, priv, "SHA256:nope", msg)}, ErrUnknownKey},
		{"none", nil, ErrSignature},
		{"garbage", []Signature{{KeyID: "SHA256:good", Sig: "%%%"}}, ErrSignature},
		{"expired key now", []Signature{sign(t, oldPriv, "SHA256:old", msg)}, ErrSignature},
	}
	for _, c := range cases {
		err := kr.verify("left-pad", "1.3.0", "sha512-abc", c.sigs, now)
		if c.want == nil && err != nil || c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
}

func TestExpiredKeyValidForOlderPublish(t *testing.T) {
	expires := time.Now().Add(-time.Hour)
	priv, pub := newKey(t, "SHA256:old", &expires)
	kr, err := newKeyring([]RegistryKey{pub})
	if err != nil {
		t.Fatal(err)
	}
	s := sign(t, priv, "SHA256:old", "a@1.0.0:sha512-x")
	if err := kr.verify("a", "1.0.0", "sha512-x", []Signature{s}, expires.Add(-time.Minute)); err != nil {
		t.Fatalf("published before expiry: %v", err)
	}
	if err := kr.verify("a", "1.0.0", "sha512-x", []Signature{s}, expires); !errors.Is(err, ErrSignature) {
		t.Fatalf("published at expiry: %v", err)
	}
}

func TestNewKeyringRejectsBadKeys(t *testing.T) {
	if _, err := newKeyring([]RegistryKey{{KeyID: "a", Key: "!!"}}); err == nil {
		t.Error("bad base64 accepted")
	}
	if _, err := newKeyring([]RegistryKey{{KeyID: "a", Key: base64.StdEncoding.EncodeToString([]byte("junk"))}}); err == nil {
		t.Error("junk DER accepted")
	}
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&p384.PublicKey)
	if _, err := newKeyring([]RegistryKey{{KeyID: "a", Key: base64.StdEncoding.EncodeToString(der)}}); err == nil {
		t.Error("P-384 accepted")
	}
}

func TestParseKeys(t *testing.T) {
	keys, err := ParseKeys([]byte(`{"keys":[{"expires":null,"keyid":"SHA256:a","keytype":"ecdsa-sha2-nistp256","scheme":"ecdsa-sha2-nistp256","key":"AAAA"},{"expires":"2025-01-29T00:00:00.000Z","keyid":"SHA256:b","key":"BBBB"}]}`))
	if err != nil || len(keys) != 2 || keys[0].Expires != nil || keys[1].Expires == nil || keys[1].Expires.Year() != 2025 {
		t.Fatalf("keys = %+v, %v", keys, err)
	}
}

func sri(b []byte) string {
	s := sha512.Sum512(b)
	return "sha512-" + base64.StdEncoding.EncodeToString(s[:])
}

func TestSHA512FromSRI(t *testing.T) {
	data := []byte("hello")
	s := sha512.Sum512(data)
	got, err := SHA512FromSRI("sha1-AAAA " + sri(data) + "?opt")
	if err != nil || !bytes.Equal(got, s[:]) {
		t.Fatalf("got %x, %v", got, err)
	}
	for _, bad := range []string{"", "sha1-AAAA", "sha512-!!!", "sha512-AAAA"} {
		if _, err := SHA512FromSRI(bad); !errors.Is(err, ErrIntegrity) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

func TestIntegrityTransport(t *testing.T) {
	data := []byte(strings.Repeat("tarball", 1000))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/tampered" {
			_, _ = w.Write(append(append([]byte{}, data...), '!'))
			return
		}
		_, _ = w.Write(data)
	}))
	t.Cleanup(srv.Close)
	want, _ := SHA512FromSRI(sri(data))
	c := http.Client{Transport: integrityTransport{base: http.DefaultTransport}}
	get := func(path string, withWant bool) error {
		ctx := context.Background()
		if withWant {
			ctx = context.WithValue(ctx, sriKey{}, want)
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+path, nil)
		resp, err := c.Do(req)
		if err != nil {
			return err
		}
		defer func() { _ = resp.Body.Close() }()
		_, err = io.Copy(io.Discard, resp.Body)
		return err
	}
	if err := get("/ok", true); err != nil {
		t.Errorf("ok: %v", err)
	}
	if err := get("/tampered", true); !errors.Is(err, ErrIntegrity) {
		t.Errorf("tampered: %v", err)
	}
	if err := get("/tampered", false); err != nil {
		t.Errorf("unchecked request must pass through: %v", err)
	}
}
