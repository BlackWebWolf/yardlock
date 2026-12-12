package pinning

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// PGLocker holds a session-level Postgres advisory lock per key. Give it a pool of its own: a held lock pins
// a connection for the whole download, and waiters on a shared pool could starve the fetch's own queries.
type PGLocker struct{ Pool *pgxpool.Pool }

func (l PGLocker) Lock(ctx context.Context, key string) (func(), error) {
	conn, err := l.Pool.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock(hashtextextended($1, 0))`, key); err != nil {
		// The lock may have been granted before the error; closing the session drops it.
		_ = conn.Hijack().Close(context.Background())
		return nil, err
	}
	return func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := conn.Exec(ctx, `SELECT pg_advisory_unlock(hashtextextended($1, 0))`, key); err != nil {
			_ = conn.Hijack().Close(ctx)
			return
		}
		conn.Release()
	}, nil
}
