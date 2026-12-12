package npmheur

import (
	_ "embed"
	"strings"
)

//go:embed top.txt
var topRaw string

// TopPackages is the bundled popularity list: a hand-curated placeholder of well-known
// names, not a ranked top-1000 (no offline source was available).
func TopPackages() []string { return strings.Fields(topRaw) }

type squat struct {
	Target string
	Kind   string
	Strong bool
}

var homoglyphs = strings.NewReplacer("0", "o", "1", "l", "3", "e", "5", "s", "rn", "m", "vv", "w", "i", "l")

func skeleton(s string) string {
	s = strings.ToLower(s)
	s = strings.NewReplacer("-", "", "_", "", ".", "").Replace(s)
	return homoglyphs.Replace(s)
}

// osaDistance is Damerau-Levenshtein with adjacent transpositions (optimal string alignment).
func osaDistance(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	d := make([][]int, len(ra)+1)
	for i := range d {
		d[i] = make([]int, len(rb)+1)
		d[i][0] = i
	}
	for j := range d[0] {
		d[0][j] = j
	}
	for i := 1; i <= len(ra); i++ {
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			d[i][j] = min(d[i-1][j]+1, d[i][j-1]+1, d[i-1][j-1]+cost)
			if i > 1 && j > 1 && ra[i-1] == rb[j-2] && ra[i-2] == rb[j-1] {
				d[i][j] = min(d[i][j], d[i-2][j-2]+1)
			}
		}
	}
	return d[len(ra)][len(rb)]
}

type squatChecker struct {
	known map[string]bool
	top   []string
}

func newSquatChecker(top []string) *squatChecker {
	c := &squatChecker{known: map[string]bool{}}
	for _, t := range top {
		t = strings.ToLower(t)
		c.known[t] = true
		c.top = append(c.top, t)
	}
	return c
}

const minSquatLen = 4

func (c *squatChecker) check(name string) []squat {
	name = strings.ToLower(name)
	if c.known[name] || len(name) < minSquatLen {
		return nil
	}
	var out []squat
	// @types/<x> is DefinitelyTyped's typing of <x>; other scopes routinely ship @scope/<popular> integrations
	// (@testing-library/react), so scope confusion alone is only a near match.
	if scope, base, ok := strings.Cut(name, "/"); ok && strings.HasPrefix(scope, "@") && scope != "@types" && c.known[base] {
		out = append(out, squat{Target: base, Kind: "scope confusion"})
	}
	for _, t := range c.top {
		if len(t) < minSquatLen || strings.HasPrefix(t, "@") != strings.HasPrefix(name, "@") {
			continue
		}
		switch d := osaDistance(name, t); {
		case skeleton(name) == skeleton(t):
			out = append(out, squat{Target: t, Kind: "homoglyph or separator variant", Strong: true})
		case d == 1:
			out = append(out, squat{Target: t, Kind: "edit distance 1", Strong: true})
		case d == 2 && len(t) >= 6:
			out = append(out, squat{Target: t, Kind: "edit distance 2"})
		}
	}
	return out
}
