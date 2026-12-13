package fakeupstream_test

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/BlackWebWolf/yardlock/internal/testutil/fakeupstream"
)

func get(t *testing.T, url string) []byte {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		t.Fatalf("GET %s: %d", url, resp.StatusCode)
	}
	return b
}

func getJSON(t *testing.T, url string, v any) {
	t.Helper()
	if err := json.Unmarshal(get(t, url), v); err != nil {
		t.Fatal(err)
	}
}

type tfDownload struct {
	DownloadURL   string `json:"download_url"`
	ShasumsURL    string `json:"shasums_url"`
	ShasumsSigURL string `json:"shasums_signature_url"`
	Shasum        string `json:"shasum"`
	Filename      string `json:"filename"`
	SigningKeys   struct {
		GPG []struct {
			KeyID      string `json:"key_id"`
			AsciiArmor string `json:"ascii_armor"`
		} `json:"gpg_public_keys"`
	} `json:"signing_keys"`
}

func tfFetch(t *testing.T, tf *fakeupstream.Terraform, version string) (tfDownload, []byte, []string) {
	var d tfDownload
	getJSON(t, tf.URL+"/v1/providers/yardlock/fake/"+version+"/download/linux/amd64", &d)
	zip := get(t, d.DownloadURL)
	sums := get(t, d.ShasumsURL)
	sig := get(t, d.ShasumsSigURL)
	var keyIDs []string
	for _, k := range d.SigningKeys.GPG {
		kr, err := openpgp.ReadArmoredKeyRing(strings.NewReader(k.AsciiArmor))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := openpgp.CheckDetachedSignature(kr, bytes.NewReader(sums), bytes.NewReader(sig), nil); err != nil {
			t.Fatalf("signature %s: %v", version, err)
		}
		keyIDs = append(keyIDs, k.KeyID)
	}
	if len(keyIDs) == 0 {
		t.Fatal("no signing keys")
	}
	if !strings.Contains(string(sums), d.Shasum+"  "+d.Filename) {
		t.Fatalf("SHA256SUMS lacks %s", d.Filename)
	}
	return d, zip, keyIDs
}

func TestTerraform(t *testing.T) {
	tf := fakeupstream.NewTerraform(t)
	var disc map[string]string
	getJSON(t, tf.URL+"/.well-known/terraform.json", &disc)
	if disc["providers.v1"] == "" {
		t.Fatal("no providers.v1")
	}
	var vs struct {
		Versions []struct{ Version string } `json:"versions"`
	}
	getJSON(t, tf.URL+disc["providers.v1"]+"yardlock/fake/versions", &vs)
	if len(vs.Versions) != 3 {
		t.Fatalf("versions: %+v", vs)
	}

	keys := map[string]string{}
	for _, v := range []string{"1.0.0", "1.1.0", "2.0.0"} {
		d, zip, ids := tfFetch(t, tf, v)
		sum := sha256.Sum256(zip)
		if hex.EncodeToString(sum[:]) != d.Shasum {
			t.Fatalf("%s zip checksum mismatch", v)
		}
		keys[v] = ids[0]
	}
	if keys["1.0.0"] != keys["1.1.0"] || keys["1.0.0"] == keys["2.0.0"] {
		t.Fatalf("expected key drift only at 2.0.0: %v", keys)
	}

	tf.SetTampered("1.0.0", true)
	d, zip, _ := tfFetch(t, tf, "1.0.0")
	sum := sha256.Sum256(zip)
	if hex.EncodeToString(sum[:]) == d.Shasum {
		t.Fatal("tampered zip still matches shasum")
	}
}

func TestNPM(t *testing.T) {
	n := fakeupstream.NewNPM(t)
	check := func(name, escaped string) {
		var p struct {
			DistTags map[string]string `json:"dist-tags"`
			Time     map[string]string `json:"time"`
			Versions map[string]struct {
				Dist struct{ Tarball, Integrity string }
			} `json:"versions"`
		}
		getJSON(t, n.URL+"/"+escaped, &p)
		if len(p.Versions) != len(fakeupstream.NPMPackages[name]) || p.DistTags["latest"] == "" || p.Time["modified"] == "" {
			t.Fatalf("%s packument: %+v", name, p)
		}
		for v, meta := range p.Versions {
			sum := sha512.Sum512(get(t, meta.Dist.Tarball))
			if "sha512-"+base64.StdEncoding.EncodeToString(sum[:]) != meta.Dist.Integrity {
				t.Fatalf("%s@%s integrity mismatch", name, v)
			}
		}
	}
	check("tiny-a", "tiny-a")
	check("tiny-b", "tiny-b")
	check("@yardlock/tiny-c", "@yardlock%2ftiny-c")

	n.SetTampered("tiny-a", "1.0.0", true)
	var p struct {
		Versions map[string]struct {
			Dist struct{ Tarball, Integrity string }
		}
	}
	getJSON(t, n.URL+"/tiny-a", &p)
	m := p.Versions["1.0.0"]
	sum := sha512.Sum512(get(t, m.Dist.Tarball))
	if "sha512-"+base64.StdEncoding.EncodeToString(sum[:]) == m.Dist.Integrity {
		t.Fatal("tampered tarball still matches integrity")
	}
}

func TestOCI(t *testing.T) {
	o := fakeupstream.NewOCI(t)
	for _, tag := range []string{"v1", "v2", "multi"} {
		desc, err := remote.Get(o.Ref(tag))
		if err != nil {
			t.Fatalf("%s: %v", tag, err)
		}
		if desc.Digest != o.Digests[tag] {
			t.Fatalf("%s digest mismatch", tag)
		}
	}
	if o.TokenRequests == 0 {
		t.Fatal("token flow not exercised")
	}
	idx, err := remote.Index(o.Ref("multi"))
	if err != nil {
		t.Fatal(err)
	}
	mf, _ := idx.IndexManifest()
	if len(mf.Manifests) != 2 {
		t.Fatalf("index manifests: %d", len(mf.Manifests))
	}
	if _, err := remote.Image(o.Ref("v1")); err != nil {
		t.Fatal(err)
	}

	old := o.Digests["v1"]
	if nd := o.Tamper("v1"); nd == old {
		t.Fatal("tamper did not change digest")
	}
	desc, err := remote.Get(o.Ref("v1"))
	if err != nil || desc.Digest == old {
		t.Fatalf("tag still serves old digest: %v", err)
	}
}

func TestFiles(t *testing.T) {
	f := fakeupstream.NewFiles(t)
	want := strings.Fields(string(get(t, f.URL+"/"+fakeupstream.FileName+".sha256")))[0]
	sum := sha256.Sum256(get(t, f.URL+"/"+fakeupstream.FileName))
	if hex.EncodeToString(sum[:]) != want {
		t.Fatal("checksum mismatch")
	}
	f.SetTampered(true)
	sum = sha256.Sum256(get(t, f.URL+"/"+fakeupstream.FileName))
	if hex.EncodeToString(sum[:]) == want {
		t.Fatal("tampered binary still matches")
	}
}
