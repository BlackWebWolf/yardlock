package lockfile

import (
	"bytes"
	"errors"
	"io"
	"net/url"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

type chartLock struct {
	Dependencies []struct {
		Name       string `yaml:"name"`
		Repository string `yaml:"repository"`
		Version    string `yaml:"version"`
	} `yaml:"dependencies"`
}

// parseChartLock reads Chart.lock: OCI dependencies become helm:<registry>/<path>/<chart>, HTTP dependencies
// helm:<repository URL>/<chart>, which the gateway maps to its configured repository alias.
func parseChartLock(data []byte) ([]Item, []Warning, error) {
	var f chartLock
	if err := yaml.NewDecoder(bytes.NewReader(data)).Decode(&f); err != nil && !errors.Is(err, io.EOF) {
		return nil, nil, invalid("Chart.lock: %v", err)
	}
	var (
		items []Item
		warns []Warning
	)
	for i, d := range f.Dependencies {
		if d.Name == "" || d.Version == "" {
			return nil, nil, invalid("dependencies[%d]: name and version are required", i)
		}
		repo := strings.TrimSuffix(strings.TrimSpace(d.Repository), "/")
		var pkg string
		switch {
		case strings.HasPrefix(repo, "oci://"):
			pkg = strings.TrimPrefix(repo, "oci://") + "/" + d.Name
		case strings.HasPrefix(repo, "https://") || strings.HasPrefix(repo, "http://"):
			if u, err := url.Parse(repo); err != nil || u.Host == "" {
				return nil, nil, invalid("dependencies[%d]: bad repository %q", i, d.Repository)
			}
			pkg = repo + "/" + d.Name
		default:
			warns = append(warns, Warning{d.Name, "repository " + strconvQuote(d.Repository) + " is not an http(s) or oci:// URL; skipped"})
			continue
		}
		items = append(items, Item{Format: core.FormatHelm, Package: pkg, Version: d.Version})
	}
	return items, warns, nil
}

func strconvQuote(s string) string { return `"` + s + `"` }
