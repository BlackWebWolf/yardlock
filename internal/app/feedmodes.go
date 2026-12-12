package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"sync/atomic"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/blocked"
)

// feedModeAdapter serves shadow-mode feeds from a second adapter instance. Adapters take one Mode
// each and read the feed from the path, so routing on {feed} avoids duplicating them per feed.
// Adapters whose routes carry no {feed} (OCI serves "/v2/<feed>/<repo>") name it through feedNamer.
type feedModeAdapter struct {
	core.FormatAdapter
	shadow   core.FormatAdapter
	isShadow func(feed string) bool
}

type feedNamer interface {
	FeedOf(r *http.Request) string
}

type routeCapture struct {
	patterns []string
	handlers map[string]http.Handler
}

func (c *routeCapture) Handle(pattern string, h http.Handler) {
	c.patterns = append(c.patterns, pattern)
	c.handlers[pattern] = h
}

func (a *feedModeAdapter) Mount(r core.Router) {
	enforce, shadow := &routeCapture{handlers: map[string]http.Handler{}}, &routeCapture{handlers: map[string]http.Handler{}}
	a.FormatAdapter.Mount(enforce)
	a.shadow.Mount(shadow)
	feedOf := func(r *http.Request) string { return r.PathValue("feed") }
	if fn, ok := a.FormatAdapter.(feedNamer); ok {
		feedOf = fn.FeedOf
	}
	for _, p := range enforce.patterns {
		eh, sh := enforce.handlers[p], shadow.handlers[p]
		if sh == nil {
			r.Handle(p, eh)
			continue
		}
		r.Handle(p, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if a.isShadow(feedOf(req)) {
				sh.ServeHTTP(w, req)
				return
			}
			eh.ServeHTTP(w, req)
		}))
	}
}

// checkFeedModes fails when FEED_MODES, OCI_DEFAULT_FEED or OCI_ANONYMOUS_PULL_FEEDS names a feed that does not exist.
func (d *Deps) checkFeedModes(ctx context.Context) error {
	ociDefault := d.Config.OCIDefaultFeed
	if !d.Config.HasFormat("oci") {
		ociDefault = ""
	}
	moduleDefault := d.Config.TerraformModuleDefaultFeed
	if !d.Config.HasFormat(string(core.FormatTerraformModule)) {
		moduleDefault = ""
	}
	anonFeeds := d.Config.OCIAnonymousPullFeeds
	if !d.Config.HasFormat("oci") {
		anonFeeds = nil
	}
	if len(d.Config.FeedModes) == 0 && ociDefault == "" && moduleDefault == "" && len(anonFeeds) == 0 {
		return nil
	}
	feeds, err := d.Catalog.ListFeeds(ctx)
	if err != nil {
		return fmt.Errorf("feed modes: %w", err)
	}
	known := make([]string, len(feeds))
	for i, f := range feeds {
		known[i] = f.Name
	}
	for name := range d.Config.FeedModes {
		if !slices.Contains(known, name) {
			return fmt.Errorf("YARDLOCK_FEED_MODES: unknown feed %q (feeds: %v)", name, known)
		}
	}
	for _, name := range anonFeeds {
		if !slices.Contains(known, name) {
			return fmt.Errorf("YARDLOCK_OCI_ANONYMOUS_PULL_FEEDS: unknown feed %q (feeds: %v)", name, known)
		}
	}
	if ociDefault != "" && !slices.Contains(known, ociDefault) {
		return fmt.Errorf("YARDLOCK_OCI_DEFAULT_FEED: unknown feed %q (feeds: %v)", ociDefault, known)
	}
	if moduleDefault != "" && !slices.Contains(known, moduleDefault) {
		return fmt.Errorf("YARDLOCK_TERRAFORM_MODULE_DEFAULT_FEED: unknown feed %q (feeds: %v)", moduleDefault, known)
	}
	return nil
}

// feedModes is the live serving mode of every feed: the stored mode (feeds file, yardlock feeds apply), else
// YARDLOCK_FEED_MODES, else enforce. Shadow on a protected-ref feed is refused unless YARDLOCK_ALLOW_SHADOW_PROTECTED.
type feedModes struct {
	env            map[string]blocked.Mode
	protected      []string
	allowProtected bool
	list           func(context.Context) ([]core.Feed, error)
	log            *slog.Logger

	shadow  atomic.Pointer[map[string]bool]
	refused map[string]bool
}

func (m *feedModes) isShadow(feed string) bool {
	p := m.shadow.Load()
	return p != nil && (*p)[feed]
}

// refresh re-reads the feeds and logs every mode that changed.
func (m *feedModes) refresh(ctx context.Context) error {
	feeds, err := m.list(ctx)
	if err != nil {
		return fmt.Errorf("feed modes: %w", err)
	}
	next, refused := map[string]bool{}, map[string]bool{}
	for _, f := range feeds {
		mode := blocked.Mode(f.Mode)
		if mode == "" {
			mode = m.env[f.Name]
		}
		if !mode.IsShadow() {
			continue
		}
		if slices.Contains(m.protected, f.Name) && !m.allowProtected {
			refused[f.Name] = true
			if !m.refused[f.Name] {
				m.log.Error("shadow mode refused: the feed requires a protected ref (YARDLOCK_ALLOW_SHADOW_PROTECTED); it enforces",
					"feed", f.Name)
			}
			continue
		}
		next[f.Name] = true
	}
	m.refused = refused
	prev := m.shadow.Swap(&next)
	if prev == nil {
		return nil
	}
	all := maps.Clone(*prev)
	maps.Copy(all, next)
	for _, name := range slices.Sorted(maps.Keys(all)) {
		if (*prev)[name] != next[name] {
			mode := blocked.Enforce
			if next[name] {
				mode = blocked.Shadow
			}
			m.log.Info("feed mode changed", "feed", name, "mode", mode)
		}
	}
	return nil
}

// run refreshes the modes every interval until ctx ends; a failed read keeps the previous modes.
func (m *feedModes) run(ctx context.Context, every time.Duration) error {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
			if err := m.refresh(ctx); err != nil && !errors.Is(err, context.Canceled) {
				m.log.ErrorContext(ctx, "feed mode reload failed; keeping previous modes", "err", err)
			}
		}
	}
}
