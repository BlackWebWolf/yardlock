package integrity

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
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"

	"github.com/BlackWebWolf/yardlock/internal/blob/fs"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/npm"
)

type fakeSource struct {
	tf  *TerraformMaterial
	npm *NPMMaterial
	raw map[string]RawMaterial
}

func (s fakeSource) Terraform(context.Context, core.Version) (TerraformMaterial, error) {
	if s.tf == nil {
		return TerraformMaterial{}, core.ErrNotFound
	}
	return *s.tf, nil
}

func (s fakeSource) NPM(context.Context, core.Version) (NPMMaterial, error) {
	if s.npm == nil {
		return NPMMaterial{}, core.ErrNotFound
	}
	return *s.npm, nil
}

func (s fakeSource) Raw(_ context.Context, _ core.Version, f core.VersionFile) (RawMaterial, error) {
	m, ok := s.raw[f.Path]
	if !ok {
		return RawMaterial{}, core.ErrNotFound
	}
	return m, nil
}

type fixture struct {
	store core.BlobStore
	art   core.Artifact
	flip  string // path whose first byte is flipped on Open
}

func newFixture(t *testing.T, ref core.PackageRef, name string, files map[string][]byte, mt map[string]string) *fixture {
	t.Helper()
	store, err := fs.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	fx := &fixture{store: store}
	fx.art.Version = core.Version{ID: 7, Ref: ref, Name: name}
	for p, b := range files {
		info, err := store.Put(context.Background(), "", bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		fx.art.Files = append(fx.art.Files, core.VersionFile{VersionID: 7, Path: p, Digest: info.Digest, Size: info.Size, MediaType: mt[p]})
	}
	fx.art.Open = func(ctx context.Context, f core.VersionFile) (io.ReadCloser, error) {
		rc, _, err := store.Get(ctx, core.ZoneQuarantine, f.Digest)
		if err != nil || f.Path != fx.flip {
			return rc, err
		}
		b, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			return nil, err
		}
		b[0] ^= 1
		return io.NopCloser(bytes.NewReader(b)), nil
	}
	return fx
}

func (fx *fixture) pin(path string) {
	for _, f := range fx.art.Files {
		if f.Path == path {
			fx.art.Version.Digest = f.Digest
		}
	}
}

func scan(t *testing.T, fx *fixture, src Source) core.ScanVerdict {
	t.Helper()
	v, err := New(Config{Source: src}).Scan(context.Background(), fx.art)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func want(t *testing.T, v core.ScanVerdict, st core.VerdictStatus, rule string) {
	t.Helper()
	if v.Status != st {
		t.Fatalf("status %s (%s), want %s: %+v", v.Status, v.Summary, st, v.Findings)
	}
	if rule == "" {
		return
	}
	for _, f := range v.Findings {
		if f.ID == rule {
			return
		}
	}
	t.Fatalf("no finding %s in %+v", rule, v.Findings)
}

func newKey(t *testing.T) *openpgp.Entity {
	t.Helper()
	e, err := openpgp.NewEntity("t", "", "t@example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func armoredPub(t *testing.T, e *openpgp.Entity) string {
	t.Helper()
	var b bytes.Buffer
	w, err := armor.Encode(&b, openpgp.PublicKeyType, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Serialize(w); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	return b.String()
}

func sign(t *testing.T, e *openpgp.Entity, msg []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := openpgp.ArmoredDetachSign(&b, e, bytes.NewReader(msg), nil); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func fpr(e *openpgp.Entity) string { return fmt.Sprintf("%X", e.PrimaryKey.Fingerprint) }

func sha256hex(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func TestTerraform(t *testing.T) {
	zip := []byte("provider-zip-bytes")
	ref := core.PackageRef{Format: core.FormatTerraform, Name: "hashicorp/aws"}
	mk := func() (*fixture, *TerraformMaterial, *openpgp.Entity) {
		fx := newFixture(t, ref, "1.0.0", map[string][]byte{"p_1.0.0_linux_amd64.zip": zip}, nil)
		fx.pin("p_1.0.0_linux_amd64.zip")
		k := newKey(t)
		sums := []byte(sha256hex(zip) + "  p_1.0.0_linux_amd64.zip\n")
		return fx, &TerraformMaterial{SHA256SUMS: sums, Signature: sign(t, k, sums), SigningKey: []string{armoredPub(t, k)}, PinnedFingerprints: []string{fpr(k)}}, k
	}

	t.Run("good", func(t *testing.T) {
		fx, m, _ := mk()
		want(t, scan(t, fx, fakeSource{tf: m}), core.VerdictPass, "")
	})
	t.Run("flipped byte", func(t *testing.T) {
		fx, m, _ := mk()
		fx.flip = "p_1.0.0_linux_amd64.zip"
		want(t, scan(t, fx, fakeSource{tf: m}), core.VerdictFail, RuleDigest)
	})
	t.Run("bad signature", func(t *testing.T) {
		fx, m, _ := mk()
		m.SHA256SUMS = append(m.SHA256SUMS, "x\n"...)
		want(t, scan(t, fx, fakeSource{tf: m}), core.VerdictFail, RuleSig)
	})
	t.Run("changed key", func(t *testing.T) {
		fx, m, _ := mk()
		k2 := newKey(t)
		m.Signature, m.SigningKey = sign(t, k2, m.SHA256SUMS), []string{armoredPub(t, k2)}
		want(t, scan(t, fx, fakeSource{tf: m}), core.VerdictFail, RuleKey)
	})
	t.Run("missing material", func(t *testing.T) {
		fx, _, _ := mk()
		want(t, scan(t, fx, fakeSource{}), core.VerdictError, RuleMaterial)
		want(t, scan(t, fx, nil), core.VerdictError, RuleMaterial)
	})
	t.Run("missing pinned fingerprint", func(t *testing.T) {
		fx, m, _ := mk()
		m.PinnedFingerprints = nil
		want(t, scan(t, fx, fakeSource{tf: m}), core.VerdictError, RuleMaterial)
	})
}

type npmFx struct {
	fx *fixture
	m  *NPMMaterial
	k  *ecdsa.PrivateKey
}

func mkNPM(t *testing.T) npmFx {
	t.Helper()
	tgz := []byte("tarball-bytes")
	fx := newFixture(t, core.PackageRef{Format: core.FormatNPM, Name: "left-pad"}, "1.3.0", map[string][]byte{"left-pad-1.3.0.tgz": tgz}, nil)
	fx.pin("left-pad-1.3.0.tgz")
	h := sha512.Sum512(tgz)
	sri := "sha512-" + base64.StdEncoding.EncodeToString(h[:])
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return npmFx{fx, &NPMMaterial{Integrity: sri, Keys: []npm.RegistryKey{regKey(t, "k1", k)}, Signatures: []npm.Signature{npmSig(t, "k1", k, "left-pad@1.3.0:"+sri)}}, k}
}

func regKey(t *testing.T, id string, k *ecdsa.PrivateKey) npm.RegistryKey {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return npm.RegistryKey{KeyID: id, Key: base64.StdEncoding.EncodeToString(der)}
}

func npmSig(t *testing.T, id string, k *ecdsa.PrivateKey, msg string) npm.Signature {
	t.Helper()
	d := sha256.Sum256([]byte(msg))
	s, err := ecdsa.SignASN1(rand.Reader, k, d[:])
	if err != nil {
		t.Fatal(err)
	}
	return npm.Signature{KeyID: id, Sig: base64.StdEncoding.EncodeToString(s)}
}

func TestNPM(t *testing.T) {
	t.Run("good", func(t *testing.T) {
		n := mkNPM(t)
		want(t, scan(t, n.fx, fakeSource{npm: n.m}), core.VerdictPass, "")
	})
	t.Run("flipped byte", func(t *testing.T) {
		n := mkNPM(t)
		n.fx.flip = "left-pad-1.3.0.tgz"
		v := scan(t, n.fx, fakeSource{npm: n.m})
		want(t, v, core.VerdictFail, RuleChecksum)
		want(t, v, core.VerdictFail, RuleDigest)
	})
	t.Run("bad signature", func(t *testing.T) {
		n := mkNPM(t)
		other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		n.m.Signatures = []npm.Signature{npmSig(t, "k1", other, "left-pad@1.3.0:"+n.m.Integrity)}
		want(t, scan(t, n.fx, fakeSource{npm: n.m}), core.VerdictFail, RuleSig)
	})
	t.Run("changed integrity", func(t *testing.T) {
		n := mkNPM(t)
		n.m.Integrity = "sha512-" + base64.StdEncoding.EncodeToString(make([]byte, 64))
		want(t, scan(t, n.fx, fakeSource{npm: n.m}), core.VerdictFail, RuleChecksum)
	})
	t.Run("changed key", func(t *testing.T) {
		n := mkNPM(t)
		other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		n.m.Keys = []npm.RegistryKey{regKey(t, "k1", other)}
		want(t, scan(t, n.fx, fakeSource{npm: n.m}), core.VerdictFail, RuleSig)
	})
	t.Run("missing material", func(t *testing.T) {
		n := mkNPM(t)
		want(t, scan(t, n.fx, fakeSource{}), core.VerdictError, RuleMaterial)
	})
}

func TestRaw(t *testing.T) {
	bin := []byte("tool-binary")
	ref := core.PackageRef{Format: core.FormatRaw, Name: "hashicorp/terragrunt"}
	mk := func() (*fixture, RawMaterial, *openpgp.Entity) {
		fx := newFixture(t, ref, "1.0", map[string][]byte{"tool_linux_amd64": bin}, nil)
		fx.pin("tool_linux_amd64")
		k := newKey(t)
		sums := []byte(sha256hex(bin) + "  tool_linux_amd64\n")
		return fx, RawMaterial{Checksums: sums, Signature: sign(t, k, sums), PublisherKey: armoredPub(t, k)}, k
	}
	src := func(m RawMaterial) Source { return fakeSource{raw: map[string]RawMaterial{"tool_linux_amd64": m}} }

	t.Run("good", func(t *testing.T) {
		fx, m, _ := mk()
		want(t, scan(t, fx, src(m)), core.VerdictPass, "")
	})
	t.Run("good signature over file", func(t *testing.T) {
		fx, m, k := mk()
		m.Checksums, m.Signature = nil, sign(t, k, bin)
		want(t, scan(t, fx, src(m)), core.VerdictPass, "")
	})
	t.Run("flipped byte", func(t *testing.T) {
		fx, m, _ := mk()
		fx.flip = "tool_linux_amd64"
		v := scan(t, fx, src(m))
		want(t, v, core.VerdictFail, RuleDigest)
		want(t, v, core.VerdictFail, RuleChecksum)
	})
	t.Run("bad signature", func(t *testing.T) {
		fx, m, _ := mk()
		m.Checksums = append(m.Checksums, '\n', '\n')
		want(t, scan(t, fx, src(m)), core.VerdictFail, RuleSig)
	})
	t.Run("changed key", func(t *testing.T) {
		fx, m, _ := mk()
		m.PublisherKey = armoredPub(t, newKey(t))
		want(t, scan(t, fx, src(m)), core.VerdictFail, RuleSig)
	})
	t.Run("missing material", func(t *testing.T) {
		fx, _, _ := mk()
		want(t, scan(t, fx, fakeSource{}), core.VerdictError, RuleMaterial)
	})
}

type ociFx struct {
	fx            *fixture
	layer, config []byte
}

func mkOCI(t *testing.T, index bool) *ociFx {
	t.Helper()
	d := func(b []byte) string { return "sha256:" + sha256hex(b) }
	cfg, layer := []byte(`{"os":"linux"}`), []byte("layer-bytes")
	manifest, _ := json.Marshal(map[string]any{
		"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
		"config": map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": d(cfg), "size": len(cfg)},
		"layers": []any{map[string]any{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": d(layer), "size": len(layer)}},
	})
	ref := core.PackageRef{Format: core.FormatOCI, Name: "library/alpine"}
	files := map[string][]byte{"config": cfg, "layer-0": layer}
	mt := map[string]string{"manifest": "application/vnd.oci.image.manifest.v1+json"}
	root := manifest
	if index {
		root, _ = json.Marshal(map[string]any{
			"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
			"manifests": []any{map[string]any{"mediaType": mt["manifest"], "digest": d(manifest), "size": len(manifest)}},
		})
		files["abc/manifest"] = manifest
		mt["abc/manifest"] = mt["manifest"]
		mt["manifest"] = "application/vnd.oci.image.index.v1+json"
	}
	files["manifest"] = root
	fx := newFixture(t, ref, d(root), files, mt)
	fx.pin("manifest")
	return &ociFx{fx, layer, cfg}
}

func TestOCI(t *testing.T) {
	for _, index := range []bool{false, true} {
		t.Run(fmt.Sprintf("index=%v", index), func(t *testing.T) {
			t.Run("good", func(t *testing.T) {
				want(t, scan(t, mkOCI(t, index).fx, nil), core.VerdictPass, "")
			})
			t.Run("flipped layer byte", func(t *testing.T) {
				o := mkOCI(t, index)
				o.fx.flip = "layer-0"
				want(t, scan(t, o.fx, nil), core.VerdictFail, RuleDigest)
			})
			t.Run("flipped manifest byte", func(t *testing.T) {
				o := mkOCI(t, index)
				o.fx.flip = "manifest"
				want(t, scan(t, o.fx, nil), core.VerdictFail, RuleDigest)
			})
			t.Run("missing blob", func(t *testing.T) {
				o := mkOCI(t, index)
				files := o.fx.art.Files[:0:0]
				for _, f := range o.fx.art.Files {
					if f.Path != "layer-0" {
						files = append(files, f)
					}
				}
				o.fx.art.Files = files
				want(t, scan(t, o.fx, nil), core.VerdictFail, RuleOCI)
			})
			t.Run("version name differs", func(t *testing.T) {
				o := mkOCI(t, index)
				o.fx.art.Version.Name = "sha256:" + sha256hex([]byte("other"))
				want(t, scan(t, o.fx, nil), core.VerdictFail, RuleOCI)
			})
		})
	}
	t.Run("missing index child", func(t *testing.T) {
		o := mkOCI(t, true)
		files := o.fx.art.Files[:0:0]
		for _, f := range o.fx.art.Files {
			if f.Path != "abc/manifest" {
				files = append(files, f)
			}
		}
		o.fx.art.Files = files
		want(t, scan(t, o.fx, nil), core.VerdictFail, RuleOCI)
	})
	t.Run("blob gone from store", func(t *testing.T) {
		o := mkOCI(t, false)
		o.fx.art.Files = append(o.fx.art.Files, core.VersionFile{Path: "ghost", Digest: core.Digest("sha256:" + sha256hex([]byte("ghost")))})
		want(t, scan(t, o.fx, nil), core.VerdictFail, RuleBlob)
	})
	t.Run("no pinned digest", func(t *testing.T) {
		o := mkOCI(t, false)
		o.fx.art.Version.Digest = ""
		want(t, scan(t, o.fx, nil), core.VerdictError, RuleMaterial)
	})
}
