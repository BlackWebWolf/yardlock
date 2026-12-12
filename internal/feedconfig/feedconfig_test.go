package feedconfig

import (
	"strings"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/formats/blocked"
)

const valid = `
feeds:
  sandbox:
    approver_groups: [sandbox-approvers, sandbox-approvers]
    default_ttl: 30d
    min_release_age: 0
    mode: shadow
    require_protected_ref: false
    reader_groups: []
  staging:
    approver_groups: [staging-approvers]
    default_ttl: 2w
    min_release_age: 36h
    promotes_from: sandbox
  prod:
    approver_groups: []
    default_ttl: never
    min_release_age: 7d
    promotes_from: staging
    promotion_mode: auto
    promotion_min_age: 1d
    require_protected_ref: true
`

func TestParseValid(t *testing.T) {
	f, err := Parse([]byte(valid))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(f.Names(), ","); got != "prod,sandbox,staging" {
		t.Fatalf("names = %s", got)
	}
	prod, sandbox, staging := f.Feeds[0], f.Feeds[1], f.Feeds[2]
	if len(sandbox.ApproverGroups) != 1 || sandbox.DefaultTTL != 30*24*time.Hour || sandbox.MinReleaseAge != 0 ||
		sandbox.Mode == nil || *sandbox.Mode != blocked.Shadow || sandbox.RequireProtectedRef == nil || *sandbox.RequireProtectedRef {
		t.Fatalf("sandbox = %+v", sandbox)
	}
	if staging.DefaultTTL != 14*24*time.Hour || staging.MinReleaseAge != 36*time.Hour || staging.PromotionMode != "manual" || staging.Mode != nil {
		t.Fatalf("staging = %+v", staging)
	}
	if prod.DefaultTTL != 0 || len(prod.ApproverGroups) != 0 || prod.PromotionMode != "auto" ||
		prod.PromotionMinAge != 24*time.Hour || !*prod.RequireProtectedRef {
		t.Fatalf("prod = %+v", prod)
	}
}

func TestParseErrors(t *testing.T) {
	base := "    approver_groups: [a]\n    default_ttl: 30d\n    min_release_age: 0\n"
	tests := []struct{ name, doc, want string }{
		{"empty", "", "empty file"},
		{"no feeds", "feeds: {}\n", "at least one feed"},
		{"unknown top key", "feed:\n  sandbox: {}\n", "field feed not found"},
		{"unknown feed key", "feeds:\n  sandbox:\n" + base + "    approvers: [x]\n", "field approvers not found"},
		{"bad name", "feeds:\n  Prod:\n" + base, "name must match"},
		{"ui route name", "feeds:\n  packages:\n" + base, "reserved for a UI or gateway route"},
		{"api name", "feeds:\n  api:\n" + base, "reserved for a UI or gateway route"},
		{"null feed", "feeds:\n  sandbox:\n", "required"},
		{"missing groups", "feeds:\n  sandbox:\n    default_ttl: 30d\n    min_release_age: 0\n", "approver_groups is required"},
		{"missing ttl", "feeds:\n  sandbox:\n    approver_groups: [a]\n    min_release_age: 0\n", "default_ttl is required"},
		{"missing age", "feeds:\n  sandbox:\n    approver_groups: [a]\n    default_ttl: 30d\n", "min_release_age is required"},
		{"bad ttl", "feeds:\n  sandbox:\n    approver_groups: [a]\n    default_ttl: soon\n    min_release_age: 0\n", "default_ttl"},
		{"zero ttl", "feeds:\n  sandbox:\n    approver_groups: [a]\n    default_ttl: 0\n    min_release_age: 0\n", "positive"},
		{"bad group", "feeds:\n  sandbox:\n    approver_groups: [\"a b\"]\n    default_ttl: 30d\n    min_release_age: 0\n", "approver group"},
		{"reader groups", "feeds:\n  sandbox:\n" + base + "    reader_groups: [devs]\n", "reserved"},
		{"bad mode", "feeds:\n  sandbox:\n" + base + "    mode: audit\n", "enforce or shadow"},
		{"bad promotion mode", "feeds:\n  sandbox:\n" + base + "    promotion_mode: sometimes\n", "manual or auto"},
		{"auto without source", "feeds:\n  sandbox:\n" + base + "    promotion_mode: auto\n", "needs promotes_from"},
		{"unknown source", "feeds:\n  sandbox:\n" + base + "    promotes_from: qa\n", "not a feed in this file"},
		{"self source", "feeds:\n  sandbox:\n" + base + "    promotes_from: sandbox\n", "cycle"},
		{"cycle", "feeds:\n  a:\n" + base + "    promotes_from: b\n  b:\n" + base + "    promotes_from: a\n", "cycle"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.doc))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestFormatDuration(t *testing.T) {
	for d, want := range map[time.Duration]string{0: "0", 48 * time.Hour: "2d", 36 * time.Hour: "36h0m0s"} {
		if got := FormatDuration(d); got != want {
			t.Errorf("FormatDuration(%s) = %s, want %s", d, got, want)
		}
		if back, err := parseDuration(FormatDuration(d)); err != nil || back != d {
			t.Errorf("round trip %s = %s %v", d, back, err)
		}
	}
}
