package webroutes

import (
	"os"
	"regexp"
	"slices"
	"testing"
)

// Every client-side route in the web router must be under a prefix the gateway serves index.html for.
func TestCoversWebRouter(t *testing.T) {
	src, err := os.ReadFile("../../web/src/App.tsx")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`<Route[^>]*\bpath="([^"]+)"`).FindAllStringSubmatch(string(src), -1)
	if len(m) == 0 {
		t.Fatal("no routes found in web/src/App.tsx")
	}
	for _, g := range m {
		if g[1] == "*" {
			continue
		}
		if !IsUI("/" + g[1]) {
			t.Errorf("web route %q is not covered by webroutes.UI", g[1])
		}
	}
	for _, p := range UI {
		found := false
		for _, g := range m {
			found = found || FirstSegment(g[1]) == p
		}
		if !found {
			t.Errorf("webroutes.UI has %q, which no web route uses", p)
		}
	}
}

func TestReserved(t *testing.T) {
	for _, n := range slices.Concat(UI, []string{"api", "v2", "auth"}) {
		if !Reserved(n) {
			t.Errorf("%s not reserved", n)
		}
	}
	for _, n := range []string{"prod", "staging", "sandbox"} {
		if Reserved(n) {
			t.Errorf("%s reserved", n)
		}
	}
}
