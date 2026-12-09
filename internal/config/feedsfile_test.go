package config

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/BlackWebWolf/yardlock/internal/formats/blocked"
)

func TestFeedsFile(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	feed := func(name, extra string) string {
		return "  " + name + ":\n    approver_groups: [" + name + "-approvers]\n    default_ttl: 30d\n    min_release_age: 0\n" + extra
	}
	file := write("feeds.yaml", "feeds:\n"+
		feed("sandbox", "    mode: shadow\n")+
		feed("staging", "    require_protected_ref: false\n")+
		feed("prod", "")+
		feed("qa", "    require_protected_ref: true\n"))

	tests := []struct {
		name          string
		env           map[string]string
		wantErr       string
		wantModes     map[string]blocked.Mode
		wantProtected []string
	}{
		{name: "file governs", env: map[string]string{"YARDLOCK_FEEDS_FILE": file},
			wantModes: map[string]blocked.Mode{"sandbox": blocked.Shadow}, wantProtected: []string{"prod", "qa"}},
		{name: "env agrees", env: map[string]string{"YARDLOCK_FEEDS_FILE": file, "YARDLOCK_FEED_MODES": "sandbox=shadow,prod=enforce",
			"YARDLOCK_REQUIRE_PROTECTED_REF_FEEDS": "prod,qa"},
			wantModes: map[string]blocked.Mode{"sandbox": blocked.Shadow, "prod": blocked.Enforce}, wantProtected: []string{"prod", "qa"}},
		{name: "mode disagrees", env: map[string]string{"YARDLOCK_FEEDS_FILE": file, "YARDLOCK_FEED_MODES": "prod=enforce"},
			wantErr: `feed "sandbox" has mode shadow`},
		{name: "protected disagrees", env: map[string]string{"YARDLOCK_FEEDS_FILE": file, "YARDLOCK_REQUIRE_PROTECTED_REF_FEEDS": "staging,prod"},
			wantErr: `feed "staging" has require_protected_ref false`},
		{name: "missing file", env: map[string]string{"YARDLOCK_FEEDS_FILE": filepath.Join(dir, "nope.yaml")}, wantErr: "YARDLOCK_FEEDS_FILE"},
		{name: "invalid file", env: map[string]string{"YARDLOCK_FEEDS_FILE": write("bad.yaml", "feeds:\n  sandbox:\n    groups: [x]\n")},
			wantErr: "field groups not found"},
		{name: "shadow on protected feed refused", env: map[string]string{"YARDLOCK_FEEDS_FILE": write("p.yaml", "feeds:\n"+feed("prod", "    mode: shadow\n"))},
			wantErr: "protected"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := Load(env(tt.env))
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			got := slices.Sorted(slices.Values(c.ProtectedRefFeeds))
			if !maps.Equal(c.FeedModes, tt.wantModes) || !slices.Equal(got, tt.wantProtected) || c.Feeds == nil || len(c.Feeds.Feeds) != 4 {
				t.Fatalf("modes = %v protected = %v feeds = %v", c.FeedModes, got, c.Feeds)
			}
		})
	}
}
