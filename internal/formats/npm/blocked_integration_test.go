//go:build integration

package npm_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/blocked"
	"github.com/BlackWebWolf/yardlock/internal/formats/npm"
)

func httpGet(t *testing.T, url string) (int, http.Header, string) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, string(b)
}

func blockedStats(t *testing.T, e *env) []core.BlockedStat {
	t.Helper()
	got, err := e.cat.MostBlocked(context.Background(), core.BlockedFilter{})
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestEnforceBlockedResponseAndLog(t *testing.T) {
	e := newEnv(t, nil)
	e.fetchApprove(t, "tiny-a", "1.1.0", "prod")
	if _, err := e.ad.FetchUpstream(context.Background(), e.key("tiny-b", "0.2.0")); err != nil {
		t.Fatal(err)
	}
	code, h, body := httpGet(t, e.srv.URL+"/prod/npm/tiny-b/-/tiny-b-0.2.0.tgz")
	want := e.srv.URL + "/requests/new?feed=prod&format=npm&package=tiny-b&version=0.2.0"
	var msg struct{ Error string }
	_ = json.Unmarshal([]byte(body), &msg)
	if code != 404 || !strings.Contains(msg.Error, want) || h.Get("X-Yardlock-Request-URL") != want {
		t.Fatalf("status %d hdr %q body %s", code, h.Get("X-Yardlock-Request-URL"), body)
	}
	st := blockedStats(t, e)
	if len(st) != 1 || st[0].Ref.Name != "tiny-b" || st[0].Version != "0.2.0" || st[0].Count != 1 || st[0].WouldBlock || st[0].Feed != "prod" {
		t.Fatalf("stats = %+v", st)
	}
}

func TestShadowServesAndLogsWouldBlock(t *testing.T) {
	e := newEnv(t, func(_ *env, c *npm.Config) { c.Mode = blocked.Shadow })
	code, _, body := httpGet(t, e.srv.URL+"/prod/npm/tiny-b")
	if code != 200 || !strings.Contains(body, "0.2.0") {
		t.Fatalf("metadata %d: %s", code, body)
	}
	code, _, body = httpGet(t, e.srv.URL+"/prod/npm/tiny-b/-/tiny-b-0.2.0.tgz")
	if code != 200 || body != string(fixtureTarball(t, "tiny-b", "0.2.0")) {
		t.Fatalf("tarball %d (%d bytes)", code, len(body))
	}
	st := blockedStats(t, e)
	if len(st) != 1 || !st[0].WouldBlock || st[0].Count != 1 || st[0].Version != "0.2.0" {
		t.Fatalf("stats = %+v", st)
	}
	v, err := e.cat.GetVersion(context.Background(), e.key("tiny-b", "0.2.0"))
	if err != nil || v.Digest == "" || v.State == core.StateApproved {
		t.Fatalf("version = %+v err %v (must be pinned, not approved)", v, err)
	}
	e.up.SetTampered("tiny-a", "1.1.0", true)
	if code, _, _ := httpGet(t, e.srv.URL+"/prod/npm/tiny-a/-/tiny-a-1.1.0.tgz"); code == 200 {
		t.Fatal("shadow served a tampered tarball")
	}
}
