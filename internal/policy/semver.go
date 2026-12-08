package policy

import (
	"regexp"
	"strconv"
	"strings"
)

type semver struct {
	major, minor, patch uint64
	pre                 []string
}

var semverRE = regexp.MustCompile(`^v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$`)

func parseSemver(s string) (semver, bool) {
	m := semverRE.FindStringSubmatch(s)
	if m == nil {
		return semver{}, false
	}
	var v semver
	for i, dst := range []*uint64{&v.major, &v.minor, &v.patch} {
		n, err := strconv.ParseUint(m[i+1], 10, 64)
		if err != nil {
			return semver{}, false
		}
		*dst = n
	}
	if m[4] != "" {
		v.pre = strings.Split(m[4], ".")
	}
	return v, true
}

func (v semver) prerelease() bool { return len(v.pre) > 0 }

func (v semver) compare(o semver) int {
	for _, p := range [][2]uint64{{v.major, o.major}, {v.minor, o.minor}, {v.patch, o.patch}} {
		if p[0] != p[1] {
			if p[0] < p[1] {
				return -1
			}
			return 1
		}
	}
	return comparePre(v.pre, o.pre)
}

func comparePre(a, b []string) int {
	switch {
	case len(a) == 0 && len(b) == 0:
		return 0
	case len(a) == 0:
		return 1
	case len(b) == 0:
		return -1
	}
	for i := 0; i < len(a) && i < len(b); i++ {
		if c := compareIdent(a[i], b[i]); c != 0 {
			return c
		}
	}
	switch {
	case len(a) < len(b):
		return -1
	case len(a) > len(b):
		return 1
	}
	return 0
}

func compareIdent(a, b string) int {
	an, aerr := strconv.ParseUint(a, 10, 64)
	bn, berr := strconv.ParseUint(b, 10, 64)
	switch {
	case aerr == nil && berr == nil:
		if an < bn {
			return -1
		}
		if an > bn {
			return 1
		}
		return 0
	case aerr == nil:
		return -1
	case berr == nil:
		return 1
	}
	return strings.Compare(a, b)
}

type bumpKind string

const (
	bumpPatch bumpKind = "patch"
	bumpMinor bumpKind = "minor"
	bumpMajor bumpKind = "major"
	// bumpNew means the feed has no approved version of the package yet.
	bumpNew bumpKind = "new"
)

// classifyBump compares target against the closest lower approved version.
// Anything that cannot be proven a patch or minor step is major.
func classifyBump(target string, approved []string) bumpKind {
	if len(approved) == 0 {
		return bumpNew
	}
	t, ok := parseSemver(target)
	if !ok {
		return bumpMajor
	}
	var base *semver
	for _, a := range approved {
		v, ok := parseSemver(a)
		if !ok || v.compare(t) >= 0 {
			continue
		}
		if base == nil || v.compare(*base) > 0 {
			base = &v
		}
	}
	if base == nil {
		return bumpMajor
	}
	switch {
	case t.major != base.major:
		return bumpMajor
	case t.minor != base.minor:
		return bumpMinor
	}
	return bumpPatch
}
