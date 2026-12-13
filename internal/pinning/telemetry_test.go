package pinning_test

import (
	"context"
	"errors"
	"testing"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/pinning"
	"github.com/BlackWebWolf/yardlock/internal/telemetry/telemetrytest"
)

func TestFetchRecordsResultAndBytes(t *testing.T) {
	m := telemetrytest.New()
	e := setup(t, 0, m.Meter())
	ctx := context.Background()
	if _, err := e.f.Fetch(ctx, e.req()); err != nil {
		t.Fatal(err)
	}
	if _, err := e.f.Fetch(ctx, e.req()); err != nil {
		t.Fatal(err)
	}
	e.body.Store("tampered bytes!")
	if err := e.blobs.Delete(ctx, core.ZoneQuarantine, sum("original bytes")); err != nil {
		t.Fatal(err)
	}
	if _, err := e.f.Fetch(ctx, e.req()); !errors.Is(err, core.ErrDigestMismatch) {
		t.Fatalf("err=%v", err)
	}

	dur := m.Points(t, "yardlock.upstream.fetch.duration")
	for _, result := range []string{pinning.FetchDownloaded, pinning.FetchCached, pinning.FetchMismatch} {
		p, ok := telemetrytest.Find(dur, map[string]string{"format": "npm", "result": result})
		if !ok || p.Value != 1 {
			t.Errorf("result %s: %+v", result, dur)
		}
	}
	bytes := m.Points(t, "yardlock.upstream.fetch.bytes")
	if want := float64(len("original bytes") + len("tampered bytes!")); len(bytes) != 1 || bytes[0].Value != want {
		t.Errorf("bytes: %+v, want %v (the cached fetch downloads nothing)", bytes, want)
	}
}
