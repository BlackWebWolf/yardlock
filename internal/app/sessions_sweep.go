package app

import (
	"context"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/auth/pgsession"
)

const (
	sessionSweepEvery = 10 * time.Minute
	revokedSweepEvery = 10 * time.Minute
)

// sweepSessions deletes sessions that are expired, idle past the timeout or revoked.
func (w *Worker) sweepSessions(ctx context.Context) {
	store := &pgsession.Store{Pool: w.Pool}
	w.pollScanRuns(ctx, "session cleanup", sessionSweepEvery, func(ctx context.Context) (int, error) {
		n, err := store.DeleteExpired(ctx, w.Now(), w.Config.SessionIdleTimeout)
		if n > 0 {
			w.Log.InfoContext(ctx, "expired sessions removed", "count", n)
		}
		return 0, err
	})
}
