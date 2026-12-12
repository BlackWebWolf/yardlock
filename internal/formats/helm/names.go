package helm

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/oci"
)

var (
	// AliasRe has no dot or colon, so an alias never reads as an OCI registry host.
	AliasRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	chartRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	versionRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_-]{0,127}$`)
)

func validChart(s string) bool   { return chartRe.MatchString(s) && !strings.Contains(s, "..") }
func validVersion(s string) bool { return versionRe.MatchString(s) && !strings.Contains(s, "..") }

// IsOCIName reports a chart package stored in an OCI registry: the first element is a registry host.
func IsOCIName(name string) bool {
	first, _, _ := strings.Cut(strings.TrimPrefix(name, "oci://"), "/")
	return strings.HasPrefix(name, "oci://") || strings.ContainsAny(first, ".:") || first == "localhost"
}

// splitHTTP splits "<alias>/<chart>".
func splitHTTP(name string) (alias, chart string, ok bool) {
	alias, chart, ok = strings.Cut(name, "/")
	return alias, chart, ok && AliasRe.MatchString(alias) && validChart(chart)
}

// canonical maps the names a request may use to the package name: "<alias>/<chart>", "<repo URL>/<chart>"
// (a configured repository URL) or an OCI chart as "oci://<registry>/<path>/<chart>" or "<registry>/<path>/<chart>".
func (a *Adapter) canonical(name string) (core.PackageRef, error) {
	ref := core.PackageRef{Format: core.FormatHelm}
	if strings.HasPrefix(name, "https://") || strings.HasPrefix(name, "http://") {
		i := strings.LastIndex(name, "/")
		repo, chart := strings.TrimSuffix(name[:i], "/"), name[i+1:]
		for alias, u := range a.cfg.Repositories {
			if strings.TrimSuffix(u, "/") == repo && validChart(chart) {
				ref.Name = alias + "/" + chart
				return ref, nil
			}
		}
		return ref, fmt.Errorf("%w: helm repository %s is not configured (YARDLOCK_HELM_REPOSITORIES)", core.ErrNotFound, repo)
	}
	if IsOCIName(name) {
		if a.cfg.OCI == nil {
			return ref, fmt.Errorf("%w: OCI Helm charts need the oci format enabled", core.ErrInvalid)
		}
		canon, ok := oci.CanonicalName(strings.TrimPrefix(name, "oci://"))
		if !ok {
			return ref, fmt.Errorf("%w: invalid OCI chart name %q", core.ErrInvalid, name)
		}
		ref.Name = canon
		return ref, nil
	}
	alias, chart, ok := splitHTTP(name)
	if !ok {
		return ref, fmt.Errorf("%w: helm package %q: want <repo-alias>/<chart> or oci://<registry>/<path>/<chart>", core.ErrInvalid, name)
	}
	if _, known := a.cfg.Repositories[alias]; !known {
		return ref, fmt.Errorf("%w: helm repository alias %q is not configured (known: %s)", core.ErrNotFound, alias, strings.Join(a.aliases(), ", "))
	}
	ref.Name = alias + "/" + chart
	return ref, nil
}

func (a *Adapter) aliases() []string {
	out := make([]string, 0, len(a.cfg.Repositories))
	for k := range a.cfg.Repositories {
		out = append(out, k)
	}
	sort.Strings(out)
	return slices.Compact(out)
}
