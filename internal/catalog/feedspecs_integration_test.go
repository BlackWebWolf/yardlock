//go:build integration

package catalog_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/BlackWebWolf/yardlock/internal/audit"
	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/feedconfig"
	"github.com/BlackWebWolf/yardlock/internal/testutil"
)

const feedsDoc = `
feeds:
  sandbox:
    approver_groups: [sandbox-approvers]
    default_ttl: 30d
    min_release_age: 0
  staging:
    approver_groups: [staging-approvers, sandbox-approvers]
    default_ttl: 365d
    min_release_age: 7d
    promotes_from: sandbox
  prod:
    approver_groups: [prod-approvers]
    default_ttl: 180d
    min_release_age: 14d
    promotes_from: staging
    promotion_mode: auto
    promotion_min_age: 3d
`

func TestApplyFeedSpecs(t *testing.T) {
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, testutil.StartPostgres(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := catalog.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	cat := catalog.New(pool, catalog.WithAudit(audit.AppendTx))
	parse := func(doc string) feedconfig.File {
		t.Helper()
		f, err := feedconfig.Parse([]byte(doc))
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	apply := func(doc string, o catalog.ApplyFeedOptions) (catalog.FeedPlan, error) {
		o.Actor, o.Source = "system:feeds-file", "test"
		return cat.ApplyFeedSpecs(ctx, parse(doc).Feeds, o)
	}
	events := func(action string) []core.AuditEvent {
		t.Helper()
		evs, _, err := cat.ListAuditEvents(ctx, core.AuditFilter{Page: core.Page{Limit: 100}})
		if err != nil {
			t.Fatal(err)
		}
		var out []core.AuditEvent
		for _, e := range evs {
			if e.Action == action {
				out = append(out, e)
			}
		}
		return out
	}

	plan, err := apply(feedsDoc, catalog.ApplyFeedOptions{DryRun: true})
	if err != nil || len(plan.Changes) != 3 {
		t.Fatalf("dry run = %+v %v", plan, err)
	}
	if f, _ := cat.GetFeed(ctx, "prod"); len(f.ApproverGroups) != 0 || len(events("feed.update")) != 0 {
		t.Fatalf("dry run wrote: %+v", f)
	}

	if _, err := apply(feedsDoc, catalog.ApplyFeedOptions{}); err != nil {
		t.Fatal(err)
	}
	prod, err := cat.GetFeed(ctx, "prod")
	if err != nil {
		t.Fatal(err)
	}
	staging, _ := cat.GetFeed(ctx, "staging")
	if len(prod.ApproverGroups) != 1 || prod.ApproverGroups[0] != "prod-approvers" || prod.DefaultApprovalTTL != 180*24*time.Hour ||
		prod.MinReleaseAge != 14*24*time.Hour || prod.PromotionMode != core.PromotionAuto || prod.PromotionMinAge != 72*time.Hour ||
		prod.PromotesFrom == nil || *prod.PromotesFrom != staging.ID {
		t.Fatalf("prod = %+v", prod)
	}
	upd := events("feed.update")
	if len(upd) != 3 {
		t.Fatalf("feed.update events = %d", len(upd))
	}
	var data struct {
		Feed   string         `json:"feed"`
		Before map[string]any `json:"before"`
		After  map[string]any `json:"after"`
	}
	for _, e := range upd {
		b, _ := json.Marshal(e.Data)
		if err := json.Unmarshal(b, &data); err != nil {
			t.Fatal(err)
		}
		if data.Feed == "prod" {
			break
		}
	}
	if data.Feed != "prod" || data.After["default_ttl"] != "180d" || data.Before["default_ttl"] != "365d" || data.After["promotion_mode"] != "auto" {
		t.Fatalf("prod audit = %+v", data)
	}
	if _, ok := data.After["promotes_from"]; ok {
		t.Fatalf("unchanged promotes_from in diff: %+v", data)
	}

	if plan, err := apply(feedsDoc, catalog.ApplyFeedOptions{}); err != nil || len(plan.Changes) != 0 || len(events("feed.update")) != 3 {
		t.Fatalf("second apply = %+v %v", plan, err)
	}

	withExtra := feedsDoc + `  ai-tools:
    approver_groups: [ai-tooling]
    default_ttl: never
    min_release_age: 0
`
	if plan, err := apply(withExtra, catalog.ApplyFeedOptions{}); err != nil || len(plan.Changes) != 1 || plan.Changes[0].Action != "create" {
		t.Fatalf("create = %+v %v", plan, err)
	}
	if f, err := cat.GetFeed(ctx, "ai-tools"); err != nil || f.DefaultApprovalTTL != 0 || f.ApproverGroups[0] != "ai-tooling" {
		t.Fatalf("ai-tools = %+v %v", f, err)
	}

	plan, err = apply(feedsDoc, catalog.ApplyFeedOptions{})
	if !errors.Is(err, catalog.ErrUnlistedFeeds) || len(plan.Unlisted) != 1 || plan.Unlisted[0] != "ai-tools" {
		t.Fatalf("unlisted = %+v %v", plan, err)
	}
	if _, err := cat.GetFeed(ctx, "ai-tools"); err != nil {
		t.Fatalf("feed deleted without prune: %v", err)
	}
	if plan, err := apply(feedsDoc, catalog.ApplyFeedOptions{Prune: true}); err != nil || len(plan.Changes) != 1 || plan.Changes[0].Action != "delete" {
		t.Fatalf("prune = %+v %v", plan, err)
	}
	if _, err := cat.GetFeed(ctx, "ai-tools"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("ai-tools after prune: %v", err)
	}
	if len(events("feed.create")) != 1 || len(events("feed.delete")) != 1 {
		t.Fatalf("create/delete events missing")
	}

	if prod.Monitor != core.DefaultFeedMonitor() {
		t.Fatalf("prod monitor without a monitor block = %+v", prod.Monitor)
	}
	withMonitor := strings.Replace(feedsDoc, "    promotion_min_age: 3d\n",
		"    promotion_min_age: 3d\n    monitor: {notify_at: medium, revoke_at: critical, revoke_after: 72h}\n", 1)
	plan, err = apply(withMonitor, catalog.ApplyFeedOptions{})
	if err != nil || len(plan.Changes) != 1 || plan.Changes[0].After["monitor.revoke_at"] != "critical" ||
		plan.Changes[0].Before["monitor.revoke_at"] != "none" || plan.Changes[0].After["monitor.revoke_after"] != "3d" {
		t.Fatalf("monitor change = %+v %v", plan, err)
	}
	prod, _ = cat.GetFeed(ctx, "prod")
	if want := (core.FeedMonitor{NotifyAt: core.SeverityMedium, RevokeAt: core.SeverityCritical, RevokeAfter: 72 * time.Hour}); prod.Monitor != want {
		t.Fatalf("stored monitor = %+v", prod.Monitor)
	}
	if plan, err := apply(withMonitor, catalog.ApplyFeedOptions{}); err != nil || len(plan.Changes) != 0 {
		t.Fatalf("monitor re-apply = %+v %v", plan, err)
	}
	if err := audit.New(pool).Verify(ctx, 1, 0); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
}
