// Package lockfile turns dependency manifests into batch-request items.
package lockfile

import (
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

const (
	maxInput      = 32 << 20
	MaxItems      = 500
	maxReason     = 4000
	defaultTFHost = "registry.terraform.io"
)

// Item is one requested package version. Version is an exact version, an OCI
// digest, or (with a warning) an OCI tag.
type Item struct {
	Format    core.Format
	Package   string
	Version   string
	Integrity string
	Hashes    []string
	URL       string
}

func (i Item) key() string { return string(i.Format) + "\x00" + i.Package + "\x00" + i.Version }

type Warning struct {
	Source  string
	Message string
}

func (w Warning) String() string {
	if w.Source == "" {
		return w.Message
	}
	return w.Source + ": " + w.Message
}

var ErrUnsupported = errors.New("lockfile: unsupported file name")

// Parse detects the format from the file name and parses r.
func Parse(filename string, r io.Reader) ([]Item, []Warning, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxInput+1))
	if err != nil {
		return nil, nil, err
	}
	if len(data) > maxInput {
		return nil, nil, fmt.Errorf("%w: %s exceeds %d bytes", core.ErrInvalid, filename, maxInput)
	}
	var (
		items []Item
		warns []Warning
	)
	base := strings.ToLower(path.Base(strings.ReplaceAll(filename, "\\", "/")))
	switch {
	case base == "package-lock.json" || base == "npm-shrinkwrap.json":
		items, warns, err = parseNPM(data)
	case base == ".terraform.lock.hcl":
		items, warns, err = parseTerraform(filename, data)
	case base == "go.sum":
		items, warns, err = parseGoSum(data)
	case base == "go.mod":
		items, warns, err = parseGoMod(data)
	case base == "chart.lock":
		items, warns, err = parseChartLock(data)
	case base == "yardlock-tools.yaml" || base == "yardlock-tools.yml":
		items, warns, err = parseTools(data)
	case base == "dockerfile" || base == "containerfile" || strings.HasPrefix(base, "dockerfile.") ||
		strings.HasSuffix(base, ".dockerfile") || strings.HasSuffix(base, ".containerfile"):
		items, warns, err = parseDockerfile(data)
	case strings.HasSuffix(base, ".yaml") || strings.HasSuffix(base, ".yml"):
		items, warns, err = parseImageYAML(data)
	default:
		return nil, nil, fmt.Errorf("%w: %q", ErrUnsupported, filename)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", filename, err)
	}
	return dedupe(items), warns, nil
}

func dedupe(items []Item) []Item {
	seen := make(map[string]int, len(items))
	out := make([]Item, 0, len(items))
	for _, it := range items {
		if idx, ok := seen[it.key()]; ok {
			if out[idx].Integrity == "" {
				out[idx].Integrity = it.Integrity
			}
			continue
		}
		seen[it.key()] = len(out)
		out = append(out, it)
	}
	return out
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{core.ErrInvalid}, args...)...)
}

// VersionRef matches the OpenAPI VersionRef schema.
type VersionRef struct {
	Format  core.Format `json:"format"`
	Package string      `json:"package"`
	Version string      `json:"version"`
}

// CreateRequest matches the OpenAPI CreateRequest schema.
type CreateRequest struct {
	Items     []VersionRef `json:"items"`
	Feeds     []string     `json:"feeds"`
	Target    string       `json:"target,omitempty"`
	Reason    string       `json:"reason,omitempty"`
	Kind      string       `json:"kind,omitempty"` // normal, seed or break_glass
	ExpiresAt *time.Time   `json:"expires_at,omitempty"`
}

// ToCreateRequest builds the create-request body; every distinct item appears once.
func ToCreateRequest(items []Item, feeds []string, justification string) (CreateRequest, error) {
	items = dedupe(items)
	switch {
	case len(items) == 0:
		return CreateRequest{}, invalid("no items")
	case len(items) > MaxItems:
		return CreateRequest{}, invalid("%d items exceed the %d-item request limit", len(items), MaxItems)
	case len(feeds) == 0:
		return CreateRequest{}, invalid("at least one feed is required")
	case len(justification) > maxReason:
		return CreateRequest{}, invalid("justification exceeds %d characters", maxReason)
	}
	req := CreateRequest{Feeds: append([]string(nil), feeds...), Reason: justification}
	for _, it := range items {
		if !it.Format.Valid() || it.Package == "" || it.Version == "" {
			return CreateRequest{}, invalid("incomplete item %s:%s@%s", it.Format, it.Package, it.Version)
		}
		req.Items = append(req.Items, VersionRef{Format: it.Format, Package: it.Package, Version: it.Version})
	}
	return req, nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
