package app

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/config"
	"github.com/BlackWebWolf/yardlock/internal/formats/shadowreport"
)

// ShadowReport reads would-block records of feed (empty = all) since since, using the gateway DSN.
func ShadowReport(ctx context.Context, cfg config.Config, feed string, since, now time.Time) (shadowreport.Report, error) {
	if cfg.DSN(config.RoleServe) == "" {
		return shadowreport.Report{}, fmt.Errorf("%s (or %sDATABASE_DSN) is required", "YARDLOCK_DATABASE_DSN_GATEWAY", "YARDLOCK_")
	}
	pool, err := pgxpool.New(ctx, cfg.DSN(config.RoleServe))
	if err != nil {
		return shadowreport.Report{}, fmt.Errorf("database: %w", err)
	}
	defer pool.Close()
	return shadowreport.Build(ctx, catalog.New(pool), feed, since, now)
}
