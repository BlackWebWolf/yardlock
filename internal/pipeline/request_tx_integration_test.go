//go:build integration

package pipeline_test

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/testutil"
)

type failQueue struct{ recQueue }

func (q *failQueue) EnqueueTx(context.Context, any, core.Job, core.EnqueueOpts) error {
	return errors.New("queue down")
}

func TestRequestEnqueuesFetchInItsTransaction(t *testing.T) {
	pool, err := pgxpool.New(ctx, testutil.StartPostgres(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := catalog.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	ref := core.PackageRef{Format: core.FormatRaw, Name: "acme/tool"}
	base := catalog.New(pool)
	if _, err := base.UpsertPackage(ctx, ref, "https://up.test"); err != nil {
		t.Fatal(err)
	}
	v, err := base.DiscoverVersion(ctx, core.Version{Ref: ref, Name: "1.0.0"})
	if err != nil {
		t.Fatal(err)
	}
	req := core.Request{Requester: core.Principal{Subject: "token:dev"}, Feeds: []string{"sandbox"},
		Items: []core.RequestItem{{VersionID: v.ID}}}
	requests := func() (n int) {
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM requests`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	if _, err := catalog.New(pool, catalog.WithQueue(&failQueue{})).CreateRequest(ctx, req); err == nil {
		t.Fatal("request committed although its fetch job could not be enqueued")
	}
	if requests() != 0 {
		t.Fatal("request survived the failed enqueue")
	}

	q := &recQueue{}
	r, err := catalog.New(pool, catalog.WithQueue(q)).CreateRequest(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if len(q.jobs) != 1 || q.jobs[0].Kind != core.JobFetch || q.jobs[0].RequestItemID != r.Items[0].ID ||
		q.opts[0].UniqueKey != fmt.Sprintf("fetch:%d", r.Items[0].ID) {
		t.Fatalf("jobs = %+v opts = %+v", q.jobs, q.opts)
	}
}
