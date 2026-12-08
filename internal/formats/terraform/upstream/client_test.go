package upstream_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/terraform/upstream"
	"github.com/BlackWebWolf/yardlock/internal/testutil/fakeupstream"
)

const (
	ns  = fakeupstream.TerraformNamespace
	typ = fakeupstream.TerraformType
)

var linux = upstream.Platform{OS: "linux", Arch: "amd64"}

func fetch(t *testing.T, c *upstream.Client, version string) (*upstream.Download, []byte, error) {
	t.Helper()
	var buf bytes.Buffer
	d, err := c.Fetch(context.Background(), ns, typ, version, linux, &buf)
	return d, buf.Bytes(), err
}

// mutate fronts the fake registry and rewrites download-info JSON.
func mutate(t *testing.T, target string, fn func(m map[string]any)) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resp, err := http.Get(target + r.URL.RequestURI())
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		if !strings.Contains(r.URL.Path, "/download/") {
			w.WriteHeader(resp.StatusCode)
			_, _ = io.Copy(w, resp.Body)
			return
		}
		var m map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		fn(m)
		_ = json.NewEncoder(w).Encode(m)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestValidProvider(t *testing.T) {
	fake := fakeupstream.NewTerraform(t)
	keys := upstream.NewMemoryKeyStore()
	c := upstream.New(fake.URL, keys)

	vs, err := c.ListVersions(context.Background(), ns, typ)
	if err != nil {
		t.Fatal(err)
	}
	if got := upstream.UpstreamVersions(vs); len(got) != 3 || got[0].Name != "1.0.0" || len(vs[0].Platforms) != 2 {
		t.Fatalf("versions: %+v", vs)
	}

	d, body, err := fetch(t, c, "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	if d.SHA256 != hex.EncodeToString(sum[:]) || d.Size != int64(len(body)) || !d.FirstSighting || d.SigningKeyFpr == "" {
		t.Fatalf("download: %+v", d)
	}
	d2, _, err := fetch(t, c, "1.1.0")
	if err != nil || d2.FirstSighting || d2.SigningKeyFpr != d.SigningKeyFpr {
		t.Fatalf("second fetch: %+v %v", d2, err)
	}
}

func TestListVersionsUnknownProvider(t *testing.T) {
	fake := fakeupstream.NewTerraform(t)
	_, err := upstream.New(fake.URL, upstream.NewMemoryKeyStore()).ListVersions(context.Background(), "nope", "nope")
	if !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("got %v", err)
	}
}

func TestBadChecksum(t *testing.T) {
	fake := fakeupstream.NewTerraform(t)
	fake.SetTampered("1.0.0", true)
	_, _, err := fetch(t, upstream.New(fake.URL, upstream.NewMemoryKeyStore()), "1.0.0")
	if !errors.Is(err, core.ErrDigestMismatch) {
		t.Fatalf("got %v", err)
	}
}

func TestRegistryShasumDisagreesWithSHA256SUMS(t *testing.T) {
	fake := fakeupstream.NewTerraform(t)
	url := mutate(t, fake.URL, func(m map[string]any) { m["shasum"] = strings.Repeat("0", 64) })
	_, _, err := fetch(t, upstream.New(url, upstream.NewMemoryKeyStore()), "1.0.0")
	if !errors.Is(err, core.ErrDigestMismatch) {
		t.Fatalf("got %v", err)
	}
}

func TestBadSignature(t *testing.T) {
	fake := fakeupstream.NewTerraform(t)
	url := mutate(t, fake.URL, func(m map[string]any) {
		m["shasums_signature_url"] = fake.URL + "/files/1.1.0/terraform-provider-fake_1.1.0_SHA256SUMS.sig"
	})
	keys := upstream.NewMemoryKeyStore()
	_, _, err := fetch(t, upstream.New(url, keys), "1.0.0")
	if !errors.Is(err, upstream.ErrSignature) {
		t.Fatalf("got %v", err)
	}
	if _, first, _ := keys.Observe(context.Background(), ns, "X"); !first {
		t.Fatal("key recorded despite failed verification")
	}
}

func TestSignedByUnknownKey(t *testing.T) {
	fake := fakeupstream.NewTerraform(t)
	url := mutate(t, fake.URL, func(m map[string]any) {
		m["signing_keys"] = map[string]any{"gpg_public_keys": []map[string]string{{"ascii_armor": fake.PublicKey("2.0.0")}}}
	})
	_, _, err := fetch(t, upstream.New(url, upstream.NewMemoryKeyStore()), "1.0.0")
	if !errors.Is(err, upstream.ErrSignature) {
		t.Fatalf("got %v", err)
	}
}

func TestKeyChanged(t *testing.T) {
	fake := fakeupstream.NewTerraform(t)
	c := upstream.New(fake.URL, upstream.NewMemoryKeyStore())
	d, _, err := fetch(t, c, "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	var body bytes.Buffer
	_, err = c.Fetch(context.Background(), ns, typ, "2.0.0", linux, &body)
	var kc *upstream.ErrSigningKeyChanged
	if !errors.As(err, &kc) {
		t.Fatalf("got %v", err)
	}
	if len(kc.Old) != 1 || kc.Old[0] != d.SigningKeyFpr || len(kc.New) != 1 || kc.New[0] == d.SigningKeyFpr || kc.Namespace != ns {
		t.Fatalf("error: %+v", kc)
	}
	if body.Len() != 0 {
		t.Fatal("archive downloaded despite key change")
	}
}

func TestOversizedDownload(t *testing.T) {
	fake := fakeupstream.NewTerraform(t)
	c := upstream.New(fake.URL, upstream.NewMemoryKeyStore())
	c.MaxDownload = 10
	_, body, err := fetch(t, c, "1.0.0")
	if !errors.Is(err, upstream.ErrTooLarge) {
		t.Fatalf("got %v", err)
	}
	if len(body) > 11 {
		t.Fatalf("wrote %d bytes", len(body))
	}
}

func TestOversizedUnannouncedLength(t *testing.T) {
	zip := bytes.Repeat([]byte("x"), 4096)
	srv := newSignedRegistry(t, zip, "terraform-provider-x_1.0.0_linux_amd64.zip", true)
	srv.chunked = true
	c := upstream.New(srv.URL, upstream.NewMemoryKeyStore())
	c.MaxDownload = 100
	var buf bytes.Buffer
	_, err := c.Fetch(context.Background(), "ns", "x", "1.0.0", linux, &buf)
	if !errors.Is(err, upstream.ErrTooLarge) || buf.Len() > 101 {
		t.Fatalf("got %v, wrote %d", err, buf.Len())
	}
}

func TestSHA256SUMSMissingFile(t *testing.T) {
	zip := []byte("zip bytes")
	srv := newSignedRegistry(t, zip, "terraform-provider-x_1.0.0_linux_amd64.zip", false)
	c := upstream.New(srv.URL, upstream.NewMemoryKeyStore())
	var buf bytes.Buffer
	_, err := c.Fetch(context.Background(), "ns", "x", "1.0.0", linux, &buf)
	if !errors.Is(err, core.ErrDigestMismatch) || buf.Len() != 0 {
		t.Fatalf("got %v", err)
	}
}

func TestSelfSignedRegistryVerifies(t *testing.T) {
	zip := []byte("zip bytes")
	srv := newSignedRegistry(t, zip, "terraform-provider-x_1.0.0_linux_amd64.zip", true)
	c := upstream.New(srv.URL, upstream.NewMemoryKeyStore())
	var buf bytes.Buffer
	if _, err := c.Fetch(context.Background(), "ns", "x", "1.0.0", linux, &buf); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf.Bytes(), zip) {
		t.Fatal("body mismatch")
	}
}

type signedRegistry struct {
	*httptest.Server
	chunked bool
}

func newSignedRegistry(t *testing.T, zip []byte, name string, listed bool) *signedRegistry {
	t.Helper()
	ent, err := openpgp.NewEntity("test", "", "t@example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	var pub bytes.Buffer
	aw, _ := armor.Encode(&pub, openpgp.PublicKeyType, nil)
	if err := ent.Serialize(aw); err != nil {
		t.Fatal(err)
	}
	_ = aw.Close()

	sum := sha256.Sum256(zip)
	hexSum := hex.EncodeToString(sum[:])
	sums := "0000000000000000000000000000000000000000000000000000000000000000  other.zip\n"
	if listed {
		sums += fmt.Sprintf("%s  %s\n", hexSum, name)
	}
	var sig bytes.Buffer
	if err := openpgp.DetachSign(&sig, ent, strings.NewReader(sums), nil); err != nil {
		t.Fatal(err)
	}

	s := &signedRegistry{}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/terraform.json", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"providers.v1":"/v1/providers/"}`))
	})
	mux.HandleFunc("/v1/providers/ns/x/1.0.0/download/linux/amd64", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"filename": name, "shasum": hexSum,
			"download_url":          s.URL + "/zip",
			"shasums_url":           s.URL + "/sums",
			"shasums_signature_url": s.URL + "/sig",
			"signing_keys":          map[string]any{"gpg_public_keys": []map[string]string{{"ascii_armor": pub.String()}}},
		})
	})
	mux.HandleFunc("/zip", func(w http.ResponseWriter, _ *http.Request) {
		if !s.chunked {
			w.Header().Set("Content-Length", fmt.Sprint(len(zip)))
		}
		_, _ = w.Write(zip[:1])
		w.(http.Flusher).Flush()
		_, _ = w.Write(zip[1:])
	})
	mux.HandleFunc("/sums", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(sums)) })
	mux.HandleFunc("/sig", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(sig.Bytes()) })
	s.Server = httptest.NewServer(mux)
	t.Cleanup(s.Close)
	return s
}
