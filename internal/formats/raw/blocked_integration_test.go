//go:build integration

package raw_test

import (
	"bytes"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/blocked"
	"github.com/BlackWebWolf/yardlock/internal/formats/raw"
	"github.com/BlackWebWolf/yardlock/internal/testutil/fakeupstream"
)

func (e *env) modeAdapter(m blocked.Mode, arts ...raw.Artifact) *raw.Adapter {
	a, err := raw.New(raw.Config{Artifacts: arts, Fetcher: e.fetcher, BaseURL: "https://yardlock.example", Mode: m},
		core.AdapterDeps{Catalog: e.cat, Blobs: e.blobs, Now: func() time.Time { return t0 }})
	check(e.t, err)
	return a
}

func TestEnforceBlockedLogged(t *testing.T) {
	e := newEnv(t)
	up := fakeupstream.NewFiles(t)
	a := e.modeAdapter(blocked.Enforce, checksumArtifact(up))
	_, err := a.FetchUpstream(ctx, key("example/tool"))
	check(t, err)
	code, msg, hdr := get(t, e.handler(a), "/prod/raw/example/tool/1.0.0/"+fakeupstream.FileName)
	want := "https://yardlock.example/requests/new?feed=prod&format=raw&package=example%2Ftool&version=1.0.0"
	if code != http.StatusNotFound || hdr.Get("X-Yardlock-Request-URL") != want || !bytes.Contains(msg, []byte(want)) {
		t.Fatalf("%d %s %v", code, msg, hdr)
	}
	st, err := e.cat.MostBlocked(ctx, core.BlockedFilter{})
	check(t, err)
	if len(st) != 1 || st[0].Count != 1 || st[0].WouldBlock || st[0].Ref.Name != "example/tool" || st[0].Version != "1.0.0" {
		t.Fatalf("stats = %+v", st)
	}
}

func TestShadowServesAndLogs(t *testing.T) {
	e := newEnv(t)
	body, _ := fixtureFile(t)
	up := fakeupstream.NewFiles(t)
	a := e.modeAdapter(blocked.Shadow, checksumArtifact(up))
	code, got, _ := get(t, e.handler(a), "/prod/raw/example/tool/1.0.0/"+fakeupstream.FileName)
	if code != http.StatusOK || !bytes.Equal(got, body) {
		t.Fatalf("shadow = %d (%d bytes)", code, len(got))
	}
	st, err := e.cat.MostBlocked(ctx, core.BlockedFilter{WouldBlock: true})
	check(t, err)
	if len(st) != 1 || !st[0].WouldBlock || st[0].Count != 1 {
		t.Fatalf("stats = %+v", st)
	}
	if v, err := e.cat.GetVersion(ctx, key("example/tool")); err != nil || v.State == core.StateApproved {
		t.Fatalf("version = %+v %v", v, err)
	}
}

func TestShadowDownloadsOnce(t *testing.T) {
	e := newEnv(t)
	body, _ := fixtureFile(t)
	up := fakeupstream.NewFiles(t)
	h := e.handler(e.modeAdapter(blocked.Shadow, checksumArtifact(up)))
	const path = "/prod/raw/example/tool/1.0.0/" + fakeupstream.FileName
	var wg sync.WaitGroup
	codes := make([]int, 10)
	for i := range codes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes[i], _, _ = get(t, h, path)
		}()
	}
	wg.Wait()
	for _, c := range codes {
		if c != http.StatusOK {
			t.Fatalf("codes %v", codes)
		}
	}
	up.Server.Close()
	if code, got, _ := get(t, h, path); code != http.StatusOK || !bytes.Equal(got, body) {
		t.Fatalf("pinned shadow file with upstream down = %d", code)
	}
	if n := up.Downloads.Load(); n != 1 {
		t.Fatalf("upstream downloads = %d, want 1", n)
	}
}

func TestShadowKeepsIntegrityChecks(t *testing.T) {
	e := newEnv(t)
	up := fakeupstream.NewFiles(t)
	up.SetTampered(true)
	a := e.modeAdapter(blocked.Shadow, checksumArtifact(up))
	code, _, _ := get(t, e.handler(a), "/prod/raw/example/tool/1.0.0/"+fakeupstream.FileName)
	if code == http.StatusOK {
		t.Fatal("shadow served tampered bytes")
	}
	if st, err := e.cat.MostBlocked(ctx, core.BlockedFilter{}); err != nil || len(st) != 0 {
		t.Fatalf("stats = %+v %v", st, err)
	}
}
