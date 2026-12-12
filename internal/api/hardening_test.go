package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// brokenCatalog fails reads with an error whose text must never reach the client.
type brokenCatalog struct {
	*fakeCatalog
	err error
}

func (b brokenCatalog) GetRequest(context.Context, core.ID) (core.Request, error) {
	return core.Request{}, b.err
}

func TestErrorBodiesHideInternals(t *testing.T) {
	const secret = `ERROR: relation "requests" does not exist (SQLSTATE 42P01) host=db.internal:5432`
	for name, err := range map[string]error{
		"raw":               errors.New(secret),
		"wrapped sentinel":  fmt.Errorf("%w: %s", core.ErrUpstream, secret),
		"wrapped not found": fmt.Errorf("%w: feed secret-feed at https://upstream.internal/x", core.ErrNotFound),
	} {
		t.Run(name, func(t *testing.T) {
			var logs bytes.Buffer
			e := newEnvWith(t, Options{Catalog: brokenCatalog{newFakeCatalog(), err}, Logger: slog.New(slog.NewTextHandler(&logs, nil))})
			res := e.do(asUser(bob), "GET", "/requests/1", nil)
			var out struct {
				Code      string `json:"code"`
				Message   string `json:"message"`
				RequestID string `json:"request_id"`
			}
			noErr(t, json.Unmarshal(res.body, &out), string(res.body))
			if res.status < 400 || out.Code == "" || out.Message == "" || len(out.RequestID) != 16 {
				t.Fatalf("%d %s", res.status, res.body)
			}
			for _, leak := range []string{"relation", "SQLSTATE", "db.internal", "secret-feed", "upstream.internal"} {
				if strings.Contains(string(res.body), leak) {
					t.Fatalf("body leaks %q: %s", leak, res.body)
				}
			}
			if !strings.Contains(logs.String(), out.RequestID) || !strings.Contains(logs.String(), "err=") {
				t.Fatalf("detail not logged with request id %s: %s", out.RequestID, logs.String())
			}
		})
	}
}

func TestInvalidErrorsCarryTheReason(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		want string
	}{
		"direct":  {fmt.Errorf("%w: invalid repository name %q", core.ErrInvalid, "node"), `invalid request: invalid repository name "node"`},
		"wrapped": {fmt.Errorf("discover at db.internal: %w", fmt.Errorf("%w: invalid reference %q", core.ErrInvalid, "x y")), `invalid request: invalid reference "x y"`},
		"bare":    {fmt.Errorf("upstream.internal: %w", core.ErrInvalid), "invalid request"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnvWith(t, Options{Catalog: brokenCatalog{newFakeCatalog(), tc.err}})
			res := e.do(asUser(bob), "GET", "/requests/1", nil)
			var out struct{ Code, Message string }
			noErr(t, json.Unmarshal(res.body, &out), string(res.body))
			if res.status != http.StatusBadRequest || out.Code != "invalid" || out.Message != tc.want {
				t.Fatalf("%d %s", res.status, res.body)
			}
			if strings.Contains(string(res.body), ".internal") {
				t.Fatalf("body leaks wrapper context: %s", res.body)
			}
		})
	}
}

func TestDecideExpiryBounds(t *testing.T) {
	f := newFixture(t)
	r := f.createLegacy(t, []string{"prod"}, "1.0.0", "1.1.0")
	item := func(i int, exp time.Time) map[string]any {
		return map[string]any{"kind": "approve", "item_ids": []int64{r.Items[i].ID}, "expires_at": exp, "reason": "ok"}
	}
	if res := decide(f, asUser(carol), r.ID, item(0, t0.Add(366*24*time.Hour))); res.status != 400 {
		t.Fatalf("beyond feed default: %d %s", res.status, res.body)
	}
	if res := decide(f, asUser(carol), r.ID, item(0, t0.Add(364*24*time.Hour))); res.status != 200 {
		t.Fatalf("within feed default: %d %s", res.status, res.body)
	}
	// already approved in another feed: the bound still applies
	f.cat.versions[2].State = core.StateApproved
	if res := decide(f, asUser(carol), r.ID, item(1, t0.Add(400*24*time.Hour))); res.status != 400 {
		t.Fatalf("already approved: %d %s", res.status, res.body)
	}

	f.cat.addVersion("2.0.0", core.StateNeedsReview)
	res := f.env.do(asUser(alice), "POST", "/requests", map[string]any{"feeds": []string{"prod"}, "reason": "x",
		"expires_at": t0.Add(24 * time.Hour), "items": []map[string]string{ref("2.0.0")}})
	if res.status != http.StatusCreated {
		t.Fatalf("create capped: %d %s", res.status, res.body)
	}
	var cr reqOut
	res.json(t, &cr)
	if res := decide(f, asUser(sam), cr.ID, map[string]any{"kind": "approve", "expires_at": t0.Add(48 * time.Hour), "reason": "ok"}); res.status != 400 {
		t.Fatalf("beyond request cap: %d %s", res.status, res.body)
	}
	// a chain step is bounded by its own feed's default: 30 days in sandbox
	if res := decide(f, asUser(sam), cr.ID, map[string]any{"kind": "approve", "expires_at": t0.Add(20 * time.Hour), "reason": "ok"}); res.status != 200 {
		t.Fatalf("sandbox step within cap: %d %s", res.status, res.body)
	}
}
