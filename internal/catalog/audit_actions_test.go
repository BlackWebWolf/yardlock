package catalog

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// TestAuditPageFiltersMatchEmittedActions keeps the web UI's audit tabs on action names the server writes: a tab
// that filters on a name nothing emits (a notification kind, say) silently shows "no events".
func TestAuditPageFiltersMatchEmittedActions(t *testing.T) {
	page, err := os.ReadFile(filepath.Join("..", "..", "web", "src", "pages", "AuditPage.tsx"))
	if err != nil {
		t.Fatal(err)
	}
	tabs := regexp.MustCompile(`type: '([a-z_.]+)'`).FindAllStringSubmatch(string(page), -1)
	if len(tabs) == 0 {
		t.Fatal("no audit tab filters found in AuditPage.tsx")
	}
	emitted := map[string]bool{}
	for _, k := range []core.DecisionKind{core.DecisionApprove, core.DecisionReject, core.DecisionRevoke, core.DecisionPromotion} {
		emitted["decision."+string(k)] = true // recordDecisionTx emits "decision."+kind
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	lit := regexp.MustCompile(`c\.emit\([^"]*"([a-z_]+\.[a-z_]+)"`)
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range lit.FindAllStringSubmatch(string(src), -1) {
			emitted[m[1]] = true
		}
	}
	for _, m := range tabs {
		if !emitted[m[1]] {
			t.Errorf("AuditPage.tsx filters on %q, which the catalog never writes to the audit log", m[1])
		}
	}
}
