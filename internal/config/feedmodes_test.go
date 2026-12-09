package config

import (
	"maps"
	"strings"
	"testing"

	"github.com/BlackWebWolf/yardlock/internal/formats/blocked"
)

func TestFeedModes(t *testing.T) {
	tests := []struct {
		name    string
		env     map[string]string
		wantErr string
		want    map[string]blocked.Mode
	}{
		{name: "default is empty", want: map[string]blocked.Mode{}},
		{name: "valid", env: map[string]string{"YARDLOCK_FEED_MODES": "sandbox=shadow, staging=enforce,prod=enforce"},
			want: map[string]blocked.Mode{"sandbox": blocked.Shadow, "staging": blocked.Enforce, "prod": blocked.Enforce}},
		{name: "bad value", env: map[string]string{"YARDLOCK_FEED_MODES": "sandbox=audit"}, wantErr: "audit"},
		{name: "missing value", env: map[string]string{"YARDLOCK_FEED_MODES": "sandbox"}, wantErr: "not feed=mode"},
		{name: "duplicate", env: map[string]string{"YARDLOCK_FEED_MODES": "sandbox=shadow,sandbox=enforce"}, wantErr: "twice"},
		{name: "prod shadow refused", env: map[string]string{"YARDLOCK_FEED_MODES": "prod=shadow"}, wantErr: "protected"},
		{name: "staging shadow refused", env: map[string]string{"YARDLOCK_FEED_MODES": "sandbox=shadow,staging=shadow"}, wantErr: "protected"},
		{name: "prod shadow allowed", env: map[string]string{"YARDLOCK_FEED_MODES": "prod=shadow", "YARDLOCK_ALLOW_SHADOW_PROTECTED": "true"},
			want: map[string]blocked.Mode{"prod": blocked.Shadow}},
		{name: "custom protected list", env: map[string]string{"YARDLOCK_FEED_MODES": "prod=shadow", "YARDLOCK_REQUIRE_PROTECTED_REF_FEEDS": "other"},
			want: map[string]blocked.Mode{"prod": blocked.Shadow}},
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
			if err != nil || !maps.Equal(c.FeedModes, tt.want) {
				t.Fatalf("modes = %v, err = %v", c.FeedModes, err)
			}
		})
	}
}
