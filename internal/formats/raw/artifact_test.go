package raw

import (
	"errors"
	"strings"
	"testing"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

func TestChecksumFor(t *testing.T) {
	h1 := strings.Repeat("a1", 32)
	h2 := strings.Repeat("B2", 32)
	h512 := strings.Repeat("c3", 64)
	cases := []struct {
		name, sums, file, want string
		err                    bool
	}{
		{"two spaces", h1 + "  tool\n" + h2 + "  other\n", "other", strings.ToLower(h2), false},
		{"binary marker and path", h1 + " *dist/tool\n", "tool", h1, false},
		{"bare", h1 + "\n", "anything", h1, false},
		{"bare sha512", h512, "x", h512, false},
		{"missing", h1 + "  tool\n" + h2 + "  other\n", "third", "", true},
		{"bare among several is ambiguous", h1 + "\n" + h2 + "  other\n", "tool", "", true},
		{"garbage", "not a hash  tool", "tool", "", true},
	}
	for _, c := range cases {
		got, err := checksumFor([]byte(c.sums), c.file)
		if (err != nil) != c.err || got != c.want {
			t.Errorf("%s: got %q, %v want %q err=%v", c.name, got, err, c.want, c.err)
		}
		if c.err && !errors.Is(err, core.ErrDigestMismatch) {
			t.Errorf("%s: err %v is not ErrDigestMismatch", c.name, err)
		}
	}
}

func TestExpandAndFileName(t *testing.T) {
	u := expand("https://h.test/v{version}/tg_{os}_{arch}", "1.2.3", Platform{"linux", "amd64"})
	if u != "https://h.test/v1.2.3/tg_linux_amd64" {
		t.Fatal(u)
	}
	if n, err := fileName(u + "?x=1"); err != nil || n != "tg_linux_amd64" {
		t.Fatalf("%q %v", n, err)
	}
}

func TestSplit(t *testing.T) {
	pkg, v, f, ok := split("hashicorp/terragrunt/1.0.0/tg_linux")
	if !ok || pkg != "hashicorp/terragrunt" || v != "1.0.0" || f != "tg_linux" {
		t.Fatal(pkg, v, f, ok)
	}
	if _, _, _, ok := split("a/b"); ok {
		t.Fatal("two segments accepted")
	}
}

func TestPrepareRejectsUnverifiable(t *testing.T) {
	_, err := New(Config{Artifacts: []Artifact{{Package: "p", URL: "https://h/x", Platforms: []Platform{{"linux", "amd64"}}}}}, core.AdapterDeps{})
	if !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("err = %v", err)
	}
	_, err = New(Config{Artifacts: []Artifact{{Package: "p", URL: "https://h/x", Platforms: []Platform{{"linux", "amd64"}},
		Signature: "https://h/x.sig", PublisherKey: "junk"}}}, core.AdapterDeps{})
	if !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("err = %v", err)
	}
}
