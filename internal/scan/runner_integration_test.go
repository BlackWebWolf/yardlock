//go:build integration

package scan

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"

	"github.com/BlackWebWolf/yardlock/internal/blob/fs"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/queue"
	"github.com/BlackWebWolf/yardlock/internal/scan/noop"
	"github.com/BlackWebWolf/yardlock/internal/testutil"
)

func TestEnqueuedScanJobStoresVerifiedVerdict(t *testing.T) {
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, testutil.StartPostgres(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := queue.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	store, err := fs.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	info, err := store.Put(ctx, "", bytes.NewReader([]byte("payload")))
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sink := &memSink{}
	r := &Runner{
		Source: memSource{
			v: core.Version{ID: 7, Ref: core.PackageRef{Format: core.FormatNPM, Name: "x"}, Digest: info.Digest},
			f: []core.VersionFile{{VersionID: 7, Path: "x.tgz", Digest: info.Digest, Size: info.Size}},
		},
		Blobs: store, Sink: sink, Key: priv, Scanners: []core.Scanner{noop.Scanner{}},
	}
	w := river.NewWorkers()
	if err := r.Register(w); err != nil {
		t.Fatal(err)
	}
	q, err := queue.New(pool, queue.WithWorkers(w))
	if err != nil {
		t.Fatal(err)
	}
	if err := q.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = q.Stop(context.Background()) })
	if err := q.Enqueue(ctx, core.Job{Kind: core.JobScan, VersionID: 7}, core.EnqueueOpts{}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		sink.mu.Lock()
		n := len(sink.vs)
		sink.mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	sink.mu.Lock()
	defer sink.mu.Unlock()
	if len(sink.vs) != 1 {
		t.Fatalf("stored %d verdicts", len(sink.vs))
	}
	if err := VerifyVerdict(pub, sink.vs[0]); err != nil {
		t.Fatal(err)
	}
	if sink.vs[0].Verdict.Status != core.VerdictPass {
		t.Fatalf("status %s", sink.vs[0].Verdict.Status)
	}
}
