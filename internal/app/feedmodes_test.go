package app

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"

	"github.com/BlackWebWolf/yardlock/internal/config"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/feedconfig"
	"github.com/BlackWebWolf/yardlock/internal/formats/blocked"
)

func TestFeedModesLive(t *testing.T) {
	feeds := []core.Feed{{Name: "sandbox"}, {Name: "adopt", Mode: "shadow"}, {Name: "prod", Mode: "shadow"}, {Name: "dev"}}
	var listErr error
	m := &feedModes{
		env: map[string]blocked.Mode{"sandbox": blocked.Shadow, "dev": blocked.Shadow}, protected: []string{"prod"},
		list: func(context.Context) ([]core.Feed, error) { return feeds, listErr },
		log:  slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	check := func(want map[string]bool) {
		t.Helper()
		for _, f := range []string{"sandbox", "adopt", "prod", "dev", "none"} {
			if m.isShadow(f) != want[f] {
				t.Errorf("%s: shadow %t, want %t", f, m.isShadow(f), want[f])
			}
		}
	}
	if m.isShadow("sandbox") {
		t.Fatal("shadow before the first read")
	}
	if err := m.refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	check(map[string]bool{"sandbox": true, "adopt": true, "dev": true})

	feeds = []core.Feed{{Name: "sandbox", Mode: "enforce"}, {Name: "adopt"}, {Name: "prod", Mode: "shadow"}, {Name: "dev"}}
	if err := m.refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	check(map[string]bool{"dev": true})

	listErr = errors.New("db down")
	if err := m.refresh(t.Context()); err == nil {
		t.Fatal("refresh hid the error")
	}
	check(map[string]bool{"dev": true})

	listErr, m.allowProtected = nil, true
	if err := m.refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	check(map[string]bool{"dev": true, "prod": true})
}

func TestCheckShadowProtected(t *testing.T) {
	shadow, no := blocked.Shadow, false
	cfg := config.Config{ProtectedRefFeeds: []string{"prod"}}
	f := feedconfig.File{Feeds: []feedconfig.Spec{{Name: "prod", Mode: &shadow}}}
	if err := checkShadowProtected(cfg, f); err == nil {
		t.Fatal("shadow prod accepted")
	}
	f.Feeds[0].RequireProtectedRef = &no
	if err := checkShadowProtected(cfg, f); err != nil {
		t.Fatalf("prod without protected ref: %v", err)
	}
	f.Feeds[0].RequireProtectedRef = nil
	cfg.AllowShadowProtected = true
	if err := checkShadowProtected(cfg, f); err != nil {
		t.Fatalf("allowed: %v", err)
	}
}
