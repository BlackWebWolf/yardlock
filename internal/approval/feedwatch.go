package approval

import (
	"context"
	"encoding/json"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// FeedChange says what changed. Resync means notifications may have been missed (start, reconnect,
// safety tick): drop every cached feed view.
type FeedChange struct {
	VersionID core.ID `json:"version_id"`
	PackageID core.ID `json:"package_id"`
	Resync    bool    `json:"-"`
}

// Watcher fans core.FeedChangedChannel out to in-process subscribers.
//
// Adapters that cache feed metadata (packument, provider index, OCI tag list) call Subscribe and
// invalidate the package's entries (or everything on Resync). The commit-to-callback latency is a
// Postgres round trip; the Resync tick bounds staleness if a notification is lost, so a cache with
// no other TTL stays within Interval (default 5s, inside the 10s feed refresh target).
type Watcher struct {
	Pool     *pgxpool.Pool
	Interval time.Duration
	Log      *slog.Logger

	mu   sync.Mutex
	subs []func(FeedChange)
}

// Subscribe registers fn; it runs on the watcher goroutine and must not block.
func (w *Watcher) Subscribe(fn func(FeedChange)) {
	w.mu.Lock()
	w.subs = append(w.subs, fn)
	w.mu.Unlock()
}

func (w *Watcher) emit(c FeedChange) {
	w.mu.Lock()
	subs := append([]func(FeedChange){}, w.subs...)
	w.mu.Unlock()
	for _, fn := range subs {
		fn(c)
	}
}

// Run listens until ctx ends, reconnecting with backoff.
func (w *Watcher) Run(ctx context.Context) error {
	backoff := time.Second
	for ctx.Err() == nil {
		start := time.Now()
		err := w.listen(ctx)
		if ctx.Err() != nil {
			break
		}
		w.log().WarnContext(ctx, "feed watcher disconnected", "err", err)
		if time.Since(start) > time.Minute {
			backoff = time.Second
		}
		select {
		case <-ctx.Done():
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, 30*time.Second)
	}
	return ctx.Err()
}

func (w *Watcher) listen(ctx context.Context) error {
	conn, err := w.Pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, "LISTEN "+pgx.Identifier{core.FeedChangedChannel}.Sanitize()); err != nil {
		return err
	}
	w.emit(FeedChange{Resync: true})
	interval := w.Interval
	if interval <= 0 {
		interval = 5 * time.Second
	}
	for {
		wctx, cancel := context.WithTimeout(ctx, interval)
		n, err := conn.Conn().WaitForNotification(wctx)
		timedOut := wctx.Err() != nil
		cancel()
		switch {
		case err == nil:
			var c FeedChange
			if json.Unmarshal([]byte(n.Payload), &c) != nil {
				c = FeedChange{Resync: true}
			}
			w.emit(c)
		case ctx.Err() != nil:
			return ctx.Err()
		case timedOut:
			w.emit(FeedChange{Resync: true})
		default:
			return err
		}
	}
}

func (w *Watcher) log() *slog.Logger {
	if w.Log != nil {
		return w.Log
	}
	return slog.Default()
}
