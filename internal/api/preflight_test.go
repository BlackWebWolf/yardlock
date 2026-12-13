package api

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

type preflightOut struct {
	Known    bool `json:"known"`
	Resolved *struct {
		ID             int64   `json:"id"`
		Version        string  `json:"version"`
		Digest         *string `json:"digest"`
		DisplayVersion string  `json:"display_version"`
		State          string  `json:"state"`
	} `json:"resolved"`
	Revocation *struct {
		RevokedAt time.Time `json:"revoked_at"`
		RevokedBy *string   `json:"revoked_by"`
		Reason    string    `json:"reason"`
	} `json:"revocation"`
	Feeds []struct {
		Feed      string `json:"feed"`
		State     string `json:"state"`
		RequestID *int64 `json:"request_id"`
	} `json:"feeds"`
	CanRequest bool `json:"can_request"`
}

func (o preflightOut) states() map[string]string {
	m := map[string]string{}
	for _, f := range o.Feeds {
		m[f.Feed] = f.State
	}
	return m
}

func preflight(t *testing.T, f *fixture, who caller, path string) preflightOut {
	t.Helper()
	res := f.env.do(who, "GET", path, nil)
	if res.status != http.StatusOK {
		t.Fatalf("%s: %d %s", path, res.status, res.body)
	}
	var out preflightOut
	res.json(t, &out)
	return out
}

func TestPreflightUnknownIsNotFetched(t *testing.T) {
	f := newFixture(t)
	called := false
	f.env = newEnvWith(t, Options{Catalog: f.cat, Hooks: f.hook, Discover: func(context.Context, core.VersionKey) (core.Version, error) {
		called = true
		return core.Version{}, core.ErrNotFound
	}})
	out := preflight(t, f, asUser(bob), "/packages/npm/nope/versions/resolve?version=1.0.0&feed=prod&feed=sandbox")
	if out.Known || out.Resolved != nil || !out.CanRequest || len(out.Feeds) != 2 || out.Feeds[0].Feed != "prod" ||
		out.states()["prod"] != "unknown" || out.states()["sandbox"] != "unknown" {
		t.Fatalf("%+v", out)
	}
	if called {
		t.Fatal("preflight asked upstream")
	}
}

func TestPreflightFeedStates(t *testing.T) {
	f := newFixture(t)
	discovered := f.cat.addVersion("1.0.0", core.StateDiscovered)
	approved := f.cat.addVersion("2.0.0", core.StateApproved)
	f.cat.approvals[[2]core.ID{1, approved}] = true
	f.cat.addVersion("3.0.0", core.StateRejected)
	f.cat.addVersion("4.0.0", core.StateExpired)
	lapsed := f.cat.addVersion("5.0.0", core.StateApproved)
	past := t0.Add(-time.Hour)
	f.cat.versions[lapsed].ExpiresAt = &past
	f.cat.approvals[[2]core.ID{1, lapsed}] = true
	id := f.create(t, []string{"prod"}, "6.0.0").ID

	path := func(v string) string { return "/packages/npm/pkg/versions/resolve?version=" + v + "&feed=sandbox,prod" }
	for v, want := range map[string]map[string]string{
		"1.0.0": {"sandbox": "requestable", "prod": "requestable"},
		"2.0.0": {"sandbox": "approved", "prod": "requestable"},
		"3.0.0": {"sandbox": "rejected", "prod": "rejected"},
		"4.0.0": {"sandbox": "expired", "prod": "expired"},
		"5.0.0": {"sandbox": "expired", "prod": "expired"},
		"6.0.0": {"sandbox": "pending", "prod": "pending"}, // the chain to prod covers sandbox too
	} {
		out := preflight(t, f, asUser(bob), path(v))
		if !out.Known || out.Resolved == nil || out.Resolved.Version != v || out.Revocation != nil || !out.CanRequest {
			t.Errorf("%s: %+v", v, out)
		}
		for feed, s := range want {
			if out.states()[feed] != s {
				t.Errorf("%s %s = %q, want %q", v, feed, out.states()[feed], s)
			}
		}
		for _, fd := range out.Feeds {
			if (fd.State == "pending") != (fd.RequestID != nil) || fd.RequestID != nil && *fd.RequestID != id {
				t.Errorf("%s %s request_id %v (request %d)", v, fd.Feed, fd.RequestID, id)
			}
		}
	}
	if out := preflight(t, f, asUser(bob), "/packages/npm/pkg/versions/resolve?version=1.0.0"); out.Resolved.ID != int64(discovered) || len(out.Feeds) != 0 {
		t.Fatalf("no feeds: %+v", out)
	}
}

func TestPreflightRevokedByTagAndDigest(t *testing.T) {
	f, digest := revokedFixture(t)
	for name, v := range map[string]string{"tag": "14", "digest": digest} {
		out := preflight(t, f, asUser(bob), "/packages/oci/docker.io%2Flibrary%2Fnode/versions/resolve?version="+v+"&feed=prod")
		if out.CanRequest || !out.Known || out.Resolved == nil || out.Resolved.ID != 50 || out.Resolved.Version != digest ||
			out.Resolved.State != "revoked" || out.states()["prod"] != "revoked" {
			t.Fatalf("%s: %+v", name, out)
		}
		if rv := out.Revocation; rv == nil || rv.RevokedBy == nil || *rv.RevokedBy != "oidc:sec" || rv.Reason != "Advisory GHSA-xxxx" || !rv.RevokedAt.Equal(t0) {
			t.Fatalf("%s: revocation %+v", name, out.Revocation)
		}
	}
}

func TestPreflightAccessAndInput(t *testing.T) {
	f, _ := revokedFixture(t)
	base := "/packages/oci/docker.io%2Flibrary%2Fnode/versions/resolve"
	if res := f.env.do(nil, "GET", base+"?version=14", nil); res.status != http.StatusUnauthorized {
		t.Fatalf("anonymous: %d %s", res.status, res.body)
	}
	for name, who := range map[string]caller{"user": asUser(bob), "token": asToken(core.Principal{Subject: "token:ci", Kind: core.PrincipalToken}),
		"pipeline": asPipeline("42")} {
		if res := f.env.do(who, "GET", base+"?version=14", nil); res.status != http.StatusOK {
			t.Fatalf("%s: %d %s", name, res.status, res.body)
		}
	}
	if res := f.env.do(asUser(bob), "GET", base, nil, true); res.status != http.StatusBadRequest {
		t.Fatalf("no version: %d", res.status)
	}
	if res := f.env.do(asUser(bob), "GET", base+"?version=14&feed=nope", nil); res.status != http.StatusBadRequest {
		t.Fatalf("unknown feed: %d %s", res.status, res.body)
	}
	if res := f.env.do(asUser(bob), "GET", "/packages/gem/x/versions/resolve?version=1", nil, true); res.status != http.StatusBadRequest {
		t.Fatalf("bad format: %d", res.status)
	}
}

func TestPreflightFeedRejectedInItsStep(t *testing.T) {
	f := newFixture(t)
	v := f.cat.addVersion("7.0.0", core.StateApproved)
	f.cat.approvals[[2]core.ID{1, v}] = true
	f.cat.requests[900] = &core.Request{ID: 900, Feeds: []string{"sandbox", "prod"}, Status: core.RequestDecided, Items: []core.RequestItem{
		{ID: 901, RequestID: 900, VersionID: v, Feed: "sandbox", Status: core.ItemApproved},
		{ID: 902, RequestID: 900, VersionID: v, Feed: "prod", Status: core.ItemRejected},
	}}
	path := "/packages/npm/pkg/versions/resolve?version=7.0.0&feed=sandbox,prod"
	if out := preflight(t, f, asUser(bob), path); out.states()["sandbox"] != "approved" || out.states()["prod"] != "rejected" || !out.CanRequest {
		t.Fatalf("after prod rejection: %+v", out.states())
	}
	f.cat.requests[910] = &core.Request{ID: 910, Feeds: []string{"prod"}, Status: core.RequestDecided, Items: []core.RequestItem{
		{ID: 911, RequestID: 910, VersionID: v, Status: core.ItemApproved},
	}}
	if out := preflight(t, f, asUser(bob), path); out.states()["prod"] != "requestable" {
		t.Fatalf("a later approval clears the rejection: %+v", out.states())
	}
}
