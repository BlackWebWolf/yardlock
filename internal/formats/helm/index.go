package helm

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Masterminds/semver/v3"
	"go.yaml.in/yaml/v3"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// Entry is one chart version of a repository index.yaml, kept whole so the served index carries every field
// the publisher wrote (description, appVersion, dependencies, annotations...).
type Entry map[string]any

type indexFile struct {
	APIVersion string             `yaml:"apiVersion"`
	Entries    map[string][]Entry `yaml:"entries"`
}

func parseIndex(b []byte) (*indexFile, error) {
	var ix indexFile
	if err := yaml.Unmarshal(b, &ix); err != nil {
		return nil, fmt.Errorf("%w: index.yaml: %v", core.ErrUpstream, err)
	}
	if ix.Entries == nil {
		ix.Entries = map[string][]Entry{}
	}
	return &ix, nil
}

func (e Entry) str(key string) string {
	s, _ := e[key].(string)
	return s
}

// Version is the chart version exactly as the index spells it.
func (e Entry) Version() string { return e.str("version") }

// Digest is the sha256 of the chart archive the index publishes, or "" when it publishes none.
func (e Entry) Digest() core.Digest {
	d := strings.ToLower(strings.TrimPrefix(e.str("digest"), "sha256:"))
	if b, err := hex.DecodeString(d); err != nil || len(b) != 32 {
		return ""
	}
	return core.Digest("sha256:" + d)
}

// Created is the publish time, when the index has one.
func (e Entry) Created() *time.Time {
	switch c := e["created"].(type) {
	case time.Time:
		t := c.UTC()
		return &t
	case string:
		if t, err := time.Parse(time.RFC3339Nano, c); err == nil {
			t = t.UTC()
			return &t
		}
	}
	return nil
}

// URL resolves the first chart URL against the repository URL, as helm does.
func (e Entry) URL(repo string) (string, error) {
	urls, _ := e["urls"].([]any)
	if len(urls) == 0 {
		return "", fmt.Errorf("%w: index entry has no urls", core.ErrUpstream)
	}
	s, _ := urls[0].(string)
	ref, err := url.Parse(s)
	if err != nil || s == "" {
		return "", fmt.Errorf("%w: chart url %q", core.ErrUpstream, s)
	}
	base, err := url.Parse(strings.TrimSuffix(repo, "/") + "/")
	if err != nil {
		return "", fmt.Errorf("%w: %v", core.ErrInvalid, err)
	}
	u := base.ResolveReference(ref)
	if u.Scheme != "https" && u.Scheme != "http" {
		return "", fmt.Errorf("%w: chart url %q", core.ErrUpstream, s)
	}
	return u.String(), nil
}

func (ix *indexFile) find(chart, version string) (Entry, bool) {
	for _, e := range ix.Entries[chart] {
		if e.Version() == version {
			return e, true
		}
	}
	return nil, false
}

// chartPath is where a feed serves a chart archive, relative to the repository URL.
func chartPath(chart, version string) string {
	return "charts/" + url.PathEscape(chart) + "/" + url.PathEscape(version) + "/" + url.PathEscape(fileName(chart, version))
}

func fileName(chart, version string) string { return chart + "-" + version + ".tgz" }

// served is e as a feed lists it: the chart URL points back at the feed and the digest is the pinned one.
func served(e Entry, chart, version string, pinned core.Digest) Entry {
	out := maps.Clone(e)
	out["name"], out["version"] = chart, version
	out["urls"] = []any{chartPath(chart, version)}
	if pinned != "" {
		out["digest"] = strings.TrimPrefix(string(pinned), "sha256:")
	}
	if _, ok := out["apiVersion"]; !ok {
		out["apiVersion"] = "v2"
	}
	return out
}

func entryJSON(e Entry) ([]byte, error) { return json.Marshal(e) }

func entryFromJSON(b []byte) (Entry, error) {
	var e Entry
	if err := json.Unmarshal(b, &e); err != nil {
		return nil, err
	}
	return e, nil
}

// renderIndex writes an index.yaml; versions are listed newest first, as helm repo index does.
func renderIndex(entries map[string][]Entry, now time.Time) ([]byte, error) {
	for _, es := range entries {
		slices.SortStableFunc(es, func(a, b Entry) int { return compareVersions(b.Version(), a.Version()) })
	}
	return yaml.Marshal(map[string]any{"apiVersion": "v1", "entries": entries, "generated": now.UTC().Format(time.RFC3339)})
}

func compareVersions(a, b string) int {
	va, errA := semver.NewVersion(a)
	vb, errB := semver.NewVersion(b)
	if errA != nil || errB != nil {
		return strings.Compare(a, b)
	}
	return va.Compare(vb)
}
