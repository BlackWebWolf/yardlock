package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/BlackWebWolf/yardlock/internal/audit"
	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/config"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/feedconfig"
)

// FeedsFileActor is the audit actor of feed changes made from YARDLOCK_FEEDS_FILE.
const FeedsFileActor = "system:feeds-file"

// applyFeedsFile writes YARDLOCK_FEEDS_FILE at serve start. Feeds the file does not list are kept as they are
// (one added by `yardlock feeds apply` must not stop the gateway) and only removed by `feeds apply --prune`.
func (d *Deps) applyFeedsFile(ctx context.Context, log *slog.Logger) error {
	if d.Config.Feeds == nil {
		return nil
	}
	plan, err := d.Catalog.ApplyFeedSpecs(ctx, d.Config.Feeds.Feeds,
		catalog.ApplyFeedOptions{Actor: FeedsFileActor, Source: "serve", KeepUnlisted: true})
	if err != nil {
		return fmt.Errorf("YARDLOCK_FEEDS_FILE: %w", err)
	}
	for _, ch := range plan.Changes {
		log.Info("feed changed by feeds file", "feed", ch.Feed, "action", ch.Action, "before", ch.Before, "after", ch.After)
	}
	if len(plan.Unlisted) > 0 {
		log.Warn("feeds in the database are not in YARDLOCK_FEEDS_FILE; kept as stored (add them to the file)", "feeds", plan.Unlisted)
	}
	return nil
}

// checkShadowProtected refuses shadow mode for a feed that requires a protected ref, as config validation does
// for YARDLOCK_FEED_MODES.
func checkShadowProtected(cfg config.Config, f feedconfig.File) error {
	var errs []error
	for _, s := range f.Feeds {
		if s.Mode == nil || !s.Mode.IsShadow() || cfg.AllowShadowProtected {
			continue
		}
		protected := slices.Contains(cfg.ProtectedRefFeeds, s.Name)
		if s.RequireProtectedRef != nil {
			protected = *s.RequireProtectedRef
		}
		if protected {
			errs = append(errs, fmt.Errorf("feed %s: shadow mode on a protected-ref feed needs YARDLOCK_ALLOW_SHADOW_PROTECTED=true", s.Name))
		}
	}
	return errors.Join(errs...)
}

// FeedsApply applies f with the gateway DSN, as `yardlock feeds apply` does.
func FeedsApply(ctx context.Context, cfg config.Config, f feedconfig.File, o catalog.ApplyFeedOptions) (catalog.FeedPlan, error) {
	pool, err := gatewayPool(ctx, cfg)
	if err != nil {
		return catalog.FeedPlan{}, err
	}
	defer pool.Close()
	if err := checkShadowProtected(cfg, f); err != nil {
		return catalog.FeedPlan{}, err
	}
	if o.Actor == "" {
		o.Actor = FeedsFileActor
	}
	return catalog.New(pool, catalog.WithAudit(audit.AppendTx)).ApplyFeedSpecs(ctx, f.Feeds, o)
}

// FeedsShow lists the feeds as stored.
func FeedsShow(ctx context.Context, cfg config.Config) ([]core.Feed, error) {
	pool, err := gatewayPool(ctx, cfg)
	if err != nil {
		return nil, err
	}
	defer pool.Close()
	return catalog.New(pool).ListFeeds(ctx)
}

func gatewayPool(ctx context.Context, cfg config.Config) (*pgxpool.Pool, error) {
	if cfg.DSN(config.RoleServe) == "" {
		return nil, fmt.Errorf("YARDLOCK_DATABASE_DSN_GATEWAY (or YARDLOCK_DATABASE_DSN) is required")
	}
	pool, err := pgxpool.New(ctx, cfg.DSN(config.RoleServe))
	if err != nil {
		return nil, fmt.Errorf("database: %w", err)
	}
	return pool, nil
}
