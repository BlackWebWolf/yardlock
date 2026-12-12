// Package builtin is the list of checks compiled into yardlock. Adding a check is one line here (docs/checks.md).
package builtin

import (
	"fmt"
	"sync"

	"github.com/BlackWebWolf/yardlock/internal/check"
	"github.com/BlackWebWolf/yardlock/internal/scan/eol"
	"github.com/BlackWebWolf/yardlock/internal/scan/external"
	"github.com/BlackWebWolf/yardlock/internal/scan/grype"
	"github.com/BlackWebWolf/yardlock/internal/scan/helmimages"
	"github.com/BlackWebWolf/yardlock/internal/scan/integrity"
	"github.com/BlackWebWolf/yardlock/internal/scan/noop"
	"github.com/BlackWebWolf/yardlock/internal/scan/npmheur"
	"github.com/BlackWebWolf/yardlock/internal/scan/vuln"
)

func descriptors() []check.Descriptor {
	return []check.Descriptor{
		noop.Check,
		integrity.Check,
		npmheur.Check,
		eol.Check,
		vuln.TrivyCheck,
		vuln.OSVCheck,
		grype.Check,
		vuln.TrivyConfigCheck,
		helmimages.Check,
	}
}

// Registry returns the built-in checks.
var Registry = sync.OnceValue(func() *check.Registry { return check.MustNew(descriptors()...) })

// Load returns the built-in checks plus the external checks declared in the checks file at path ("" = none).
func Load(readFile func(string) ([]byte, error), path string) (*check.Registry, error) {
	if path == "" {
		return Registry(), nil
	}
	b, err := readFile(path)
	if err != nil {
		return nil, fmt.Errorf("checks file: %w", err)
	}
	ds, err := external.Load(b)
	if err != nil {
		return nil, err
	}
	return Registry().With(ds...)
}
