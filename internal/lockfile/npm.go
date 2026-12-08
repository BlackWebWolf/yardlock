package lockfile

import (
	"encoding/json"
	"strings"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

type npmEntry struct {
	Name         string              `json:"name"`
	Version      string              `json:"version"`
	Resolved     string              `json:"resolved"`
	Integrity    string              `json:"integrity"`
	Link         bool                `json:"link"`
	Dependencies map[string]npmEntry `json:"dependencies"`
}

type npmPackage struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Resolved  string `json:"resolved"`
	Integrity string `json:"integrity"`
	Link      bool   `json:"link"`
}

type npmLock struct {
	Packages     map[string]npmPackage `json:"packages"`
	Dependencies map[string]npmEntry   `json:"dependencies"`
}

func parseNPM(data []byte) ([]Item, []Warning, error) {
	var lock npmLock
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, nil, invalid("package-lock.json: %v", err)
	}
	var (
		items []Item
		warns []Warning
	)
	add := func(name, where string, e npmEntry) {
		if e.Link {
			return
		}
		if e.Name != "" {
			name = e.Name
		}
		if name == "" || e.Version == "" {
			warns = append(warns, Warning{where, "entry without name or version skipped"})
			return
		}
		if !isRegistryURL(e.Resolved) || e.Version[0] < '0' || e.Version[0] > '9' {
			warns = append(warns, Warning{where, "non-registry dependency " + name + "@" + e.Version + " skipped"})
			return
		}
		items = append(items, Item{Format: core.FormatNPM, Package: name, Version: e.Version, Integrity: e.Integrity, URL: e.Resolved})
	}
	if len(lock.Packages) > 0 {
		for _, k := range sortedKeys(lock.Packages) {
			if k == "" {
				continue
			}
			i := strings.LastIndex(k, "node_modules/")
			if i < 0 {
				warns = append(warns, Warning{k, "workspace path skipped"})
				continue
			}
			p := lock.Packages[k]
			add(k[i+len("node_modules/"):], k, npmEntry{Name: p.Name, Version: p.Version, Resolved: p.Resolved, Integrity: p.Integrity, Link: p.Link})
		}
		return items, warns, nil
	}
	var walk func(deps map[string]npmEntry, depth int)
	walk = func(deps map[string]npmEntry, depth int) {
		if depth > 256 {
			return
		}
		for _, name := range sortedKeys(deps) {
			e := deps[name]
			add(name, name, e)
			walk(e.Dependencies, depth+1)
		}
	}
	walk(lock.Dependencies, 0)
	if len(lock.Dependencies) > 0 {
		warns = append(warns, Warning{"", "lockfile v1 parsed best-effort"})
	}
	return items, warns, nil
}

func isRegistryURL(u string) bool {
	return u == "" || strings.HasPrefix(u, "https://") || strings.HasPrefix(u, "http://")
}
