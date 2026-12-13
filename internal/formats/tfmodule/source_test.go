package tfmodule

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"strings"
	"testing"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

func TestParseLocation(t *testing.T) {
	const sha = "25322b6b6be69db6cca7f167d7b0e5327156a595"
	for _, c := range []struct {
		in                           string
		archiveURL, archive, sub, rp string
	}{
		{"git::https://github.com/terraform-aws-modules/terraform-aws-vpc?ref=" + sha,
			"https://codeload.github.com/terraform-aws-modules/terraform-aws-vpc/tar.gz/" + sha, "tar.gz", "", "github.com/terraform-aws-modules/terraform-aws-vpc"},
		{"git::https://github.com/acme/mods.git//modules/net?ref=v1.2.0",
			"https://codeload.github.com/acme/mods/tar.gz/v1.2.0", "tar.gz", "modules/net", "github.com/acme/mods"},
		{"github.com/acme/mods?ref=v1", "https://codeload.github.com/acme/mods/tar.gz/v1", "tar.gz", "", "github.com/acme/mods"},
		{"git::ssh://git@github.com/acme/mods.git?ref=v1", "https://codeload.github.com/acme/mods/tar.gz/v1", "tar.gz", "", "github.com/acme/mods"},
		{"git@github.com:acme/mods.git?ref=v1", "https://codeload.github.com/acme/mods/tar.gz/v1", "tar.gz", "", "github.com/acme/mods"},
		{"https://example.com/m/net-1.0.0.tar.gz", "https://example.com/m/net-1.0.0.tar.gz", "tar.gz", "", ""},
		{"https://example.com/m/net.zip//sub/dir", "https://example.com/m/net.zip", "zip", "sub/dir", ""},
		{"https://example.com/dl?id=7&archive=zip", "https://example.com/dl?id=7", "zip", "", ""},
		{"https://example.com/m.tgz//x?archive=tgz", "https://example.com/m.tgz", "tar.gz", "x", ""},
		{"http::https://example.com/m.tar.gz", "https://example.com/m.tar.gz", "tar.gz", "", ""},
	} {
		p, err := parseLocation(c.in)
		if err != nil {
			t.Errorf("%s: %v", c.in, err)
			continue
		}
		if p.archiveURL != c.archiveURL || p.archive != c.archive || p.subdir != c.sub || p.repo != c.rp {
			t.Errorf("%s: got %+v", c.in, p)
		}
	}
	p, err := parseLocation("https://example.com/m.tar.gz?checksum=sha256:" + strings.Repeat("ab", 32))
	if err != nil || p.checksum != core.Digest("sha256:"+strings.Repeat("ab", 32)) || p.archiveURL != "https://example.com/m.tar.gz" {
		t.Fatalf("checksum: %+v %v", p, err)
	}
	for _, bad := range []string{
		"s3::https://s3-eu-west-1.amazonaws.com/bucket/m.zip",
		"gcs::https://www.googleapis.com/storage/v1/b/m.zip",
		"hg::https://example.com/repo",
		"git::https://gitlab.com/acme/mods?ref=v1",
		"git::https://github.com/acme/mods",
		"https://example.com/module",
		"https://example.com/m.tar.bz2",
		"https://example.com/m.tar.gz//../etc",
		"https://example.com/m.tar.gz?checksum=md5:abc",
		"./local/module",
		"bitbucket.org/acme/mods",
	} {
		if _, err := parseLocation(bad); !errors.Is(err, ErrUnsupportedSource) || !errors.Is(err, core.ErrInvalid) {
			t.Errorf("%s: err = %v", bad, err)
		}
	}
}

func TestResolveLocation(t *testing.T) {
	ep := "https://reg.example/v1/modules/a/b/c/1.0.0/download"
	for in, want := range map[string]string{
		"/files/b.tar.gz":  "https://reg.example/files/b.tar.gz",
		"./b.tar.gz":       "https://reg.example/v1/modules/a/b/c/1.0.0/b.tar.gz",
		"git::https://x/y": "git::https://x/y",
		"github.com/a/b":   "github.com/a/b",
	} {
		if got := resolveLocation(ep, in); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
}

func TestParseName(t *testing.T) {
	if a, err := ParseName("terraform-aws-modules/vpc/aws"); err != nil || a.Name != "vpc" {
		t.Fatalf("%+v %v", a, err)
	}
	for _, bad := range []string{"a/b", "a/b/c/d", "A/b/c", "a/b/c d", "a//c"} {
		if _, err := ParseName(bad); !errors.Is(err, core.ErrInvalid) {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

func tarGz(t *testing.T, commit string, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if commit != "" {
		must(t, tw.WriteHeader(&tar.Header{Typeflag: tar.TypeXGlobalHeader, Name: "pax_global_header",
			PAXRecords: map[string]string{"comment": commit}, Format: tar.FormatPAX}))
	}
	for name, body := range files {
		must(t, tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}))
		_, err := tw.Write([]byte(body))
		must(t, err)
	}
	must(t, tw.Close())
	must(t, gz.Close())
	return buf.Bytes()
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestInspect(t *testing.T) {
	const commit = "0123456789abcdef0123456789abcdef01234567"
	gh := plan{repo: "github.com/acme/mods", ref: "v1.0.0", archive: archiveTarGz, subdir: "modules/net"}
	b := tarGz(t, commit, map[string]string{"mods-1.0.0/main.tf": "x", "mods-1.0.0/modules/net/main.tf": "y"})
	in, err := inspect(bytes.NewReader(b), gh)
	if err != nil || in.commit != commit || in.root != "mods-1.0.0/modules/net" {
		t.Fatalf("%+v %v", in, err)
	}
	if c, err := ArchiveCommit(bytes.NewReader(b)); err != nil || c != commit {
		t.Fatalf("ArchiveCommit = %q %v", c, err)
	}
	pinned := gh
	pinned.ref = strings.Repeat("f", 40)
	if _, err := inspect(bytes.NewReader(b), pinned); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("commit other than the ref: %v", err)
	}
	if _, err := inspect(bytes.NewReader(tarGz(t, "", map[string]string{"m/main.tf": "x"})), plan{repo: "github.com/a/b", ref: "v1", archive: archiveTarGz}); err == nil {
		t.Fatal("github tarball without a commit accepted")
	}
	missing := plan{archive: archiveTarGz, subdir: "nope"}
	if _, err := inspect(bytes.NewReader(b), missing); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("missing subdir: %v", err)
	}
	evil := tarGz(t, "", map[string]string{"../evil.tf": "x"})
	if _, err := inspect(bytes.NewReader(evil), plan{archive: archiveTarGz}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("traversal: %v", err)
	}

	var zb bytes.Buffer
	zw := zip.NewWriter(&zb)
	w, err := zw.Create("sub/main.tf")
	must(t, err)
	_, _ = w.Write([]byte("z"))
	must(t, zw.Close())
	if in, err := inspect(bytes.NewReader(zb.Bytes()), plan{archive: archiveZip, subdir: "sub"}); err != nil || in.root != "sub" {
		t.Fatalf("zip: %+v %v", in, err)
	}
}

func TestToken(t *testing.T) {
	a := New(Config{URLKey: bytes.Repeat([]byte{1}, 32)}, core.AdapterDeps{})
	v := core.Version{ID: 42}
	f := core.VersionFile{Path: "net-1.0.0.tar.gz", Digest: core.Digest("sha256:" + strings.Repeat("a", 64))}
	u := a.archiveURL("prod", v, f, false)
	parts := strings.Split(u, "/")
	tok, ok := parseToken(parts[len(parts)-2])
	if !ok || tok.versionID != 42 || tok.shadow {
		t.Fatalf("%s -> %+v", u, tok)
	}
	if tok.mac != a.mac("prod", 42, f.Digest, tok.exp, "e") || tok.mac == a.mac("staging", 42, f.Digest, tok.exp, "e") ||
		tok.mac == a.mac("prod", 42, f.Digest, tok.exp, "s") {
		t.Fatal("mac does not bind feed and mode")
	}
	if !strings.HasPrefix(u, "/prod/terraform-module/archive/") || strings.Contains(strings.TrimPrefix(u, "/"), "//") {
		t.Fatalf("url %s", u)
	}
}
