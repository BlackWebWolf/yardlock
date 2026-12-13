package catalog

import (
	"context"
	"fmt"
	"time"
)

// RequestBacklog is the requests of one status that name one feed.
type RequestBacklog struct {
	Status string
	Feed   string
	Count  int64
	// OldestAge is how long the oldest of them has existed.
	OldestAge time.Duration
}

// Snapshot is the catalog state exported as gauges.
type Snapshot struct {
	// Requests are the unsettled requests (open, scanning, needs_review) per feed; a request naming two feeds
	// counts in both.
	Requests []RequestBacklog
	// Versions counts versions by state.
	Versions map[string]int64
	// Expiring counts approved versions whose approval ends within the window passed to Snapshot.
	Expiring int64
}

// Snapshot reads the gauges of the catalog state: unsettled requests per status and feed with their oldest
// age, versions per state and approvals expiring within window.
func (c *Catalog) Snapshot(ctx context.Context, window time.Duration) (Snapshot, error) {
	now := c.now().UTC()
	s := Snapshot{Versions: map[string]int64{}}
	rows, err := c.pool.Query(ctx, `
SELECT r.status, f.feed, count(*), EXTRACT(EPOCH FROM $1::timestamptz - min(r.created_at))::float8
FROM requests r CROSS JOIN LATERAL unnest(r.feeds) AS f(feed)
WHERE r.status IN ('open', 'scanning', 'needs_review')
GROUP BY r.status, f.feed`, now)
	if err != nil {
		return s, fmt.Errorf("request backlog: %w", err)
	}
	for rows.Next() {
		var b RequestBacklog
		var age float64
		if err := rows.Scan(&b.Status, &b.Feed, &b.Count, &age); err != nil {
			rows.Close()
			return s, err
		}
		b.OldestAge = time.Duration(max(age, 0) * float64(time.Second))
		s.Requests = append(s.Requests, b)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return s, err
	}
	rows, err = c.pool.Query(ctx, `SELECT state, count(*) FROM versions GROUP BY state`)
	if err != nil {
		return s, fmt.Errorf("version states: %w", err)
	}
	for rows.Next() {
		var state string
		var n int64
		if err := rows.Scan(&state, &n); err != nil {
			rows.Close()
			return s, err
		}
		s.Versions[state] = n
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return s, err
	}
	err = c.pool.QueryRow(ctx, `SELECT count(*) FROM versions
		WHERE state = 'approved' AND expires_at IS NOT NULL AND expires_at <= $1`, now.Add(window)).Scan(&s.Expiring)
	if err != nil {
		return s, fmt.Errorf("expiring approvals: %w", err)
	}
	return s, nil
}
