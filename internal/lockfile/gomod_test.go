package lockfile

import (
	"errors"
	"strings"
	"testing"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

func TestGoSum(t *testing.T) {
	sum := `example.com/Dep v1.0.0 h1:aaaa=
example.com/Dep v1.0.0/go.mod h1:bbbb=
example.com/graph-only v0.3.0/go.mod h1:cccc=
example.com/old v2.0.0+incompatible h1:dddd=
example.com/p v0.0.0-20260102030405-abcdefabcdef h1:eeee=

`
	items, warns, err := Parse("app/go.sum", strings.NewReader(sum))
	if err != nil || len(warns) != 0 {
		t.Fatal(err, warns)
	}
	checkKeys(t, items, "go:example.com/Dep@v1.0.0", "go:example.com/graph-only@v0.3.0",
		"go:example.com/old@v2.0.0+incompatible", "go:example.com/p@v0.0.0-20260102030405-abcdefabcdef")
	for _, bad := range []string{"example.com/x v1.0.0\n", "example.com/x v2.0.0 h1:x=\n", "example.com/x 1.0.0 h1:x=\n"} {
		if _, _, err := Parse("go.sum", strings.NewReader(bad)); !errors.Is(err, core.ErrInvalid) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

func TestGoMod(t *testing.T) {
	mod := `module app

go 1.22

require (
	example.com/a v1.2.3
	example.com/b/v2 v2.0.1 // indirect
)

replace example.com/a => example.com/fork v1.2.4

replace example.com/c => ../c
`
	items, warns, err := Parse("go.mod", strings.NewReader(mod))
	if err != nil {
		t.Fatal(err)
	}
	checkKeys(t, items, "go:example.com/a@v1.2.3", "go:example.com/b/v2@v2.0.1", "go:example.com/fork@v1.2.4")
	if len(warns) != 3 {
		t.Fatalf("warns %v", warns)
	}
}
