package app

import (
	"testing"

	"github.com/BlackWebWolf/yardlock/internal/config"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/blocked"
)

func TestShadowFeedForMonitor(t *testing.T) {
	d := &Deps{Config: config.Config{FeedModes: map[string]blocked.Mode{"sandbox": blocked.Shadow, "prod": blocked.Shadow},
		ProtectedRefFeeds: []string{"prod"}}}
	for _, c := range []struct {
		f    core.Feed
		want bool
	}{
		{core.Feed{Name: "sandbox"}, true},
		{core.Feed{Name: "sandbox", Mode: "enforce"}, false},
		{core.Feed{Name: "staging", Mode: "shadow"}, true},
		{core.Feed{Name: "prod"}, false},
		{core.Feed{Name: "other"}, false},
	} {
		if got := d.shadowFeed(c.f); got != c.want {
			t.Errorf("%+v: shadow = %v", c.f, got)
		}
	}
	d.Config.AllowShadowProtected = true
	if !d.shadowFeed(core.Feed{Name: "prod"}) {
		t.Error("allowed protected shadow")
	}
}
