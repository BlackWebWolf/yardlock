//go:build integration

package oci_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/BlackWebWolf/yardlock/internal/audit"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/blocked"
	"github.com/BlackWebWolf/yardlock/internal/formats/oci"
	"github.com/BlackWebWolf/yardlock/internal/pinning"
	"github.com/BlackWebWolf/yardlock/internal/testutil/fakeupstream"
)

const publicURL = "https://yardlock.example"

// modeServer serves the shared catalog and blobs through an adapter pulling from the fake upstream.
func (u *upEnv) modeServer(mode blocked.Mode) *httptest.Server {
	up, err := oci.NewUpstream(oci.UpstreamConfig{
		Endpoints: map[string]string{logicalHost: u.fake.Host}, Transport: u.hook, Concurrency: 2, Registerer: prometheus.NewRegistry(),
	})
	ok(u.t, err)
	f, err := pinning.New(pinning.Config{Catalog: u.cat, Blobs: u.blobs, Audit: audit.New(u.cat.pool), HTTP: up.Client(), Registerer: prometheus.NewRegistry()})
	ok(u.t, err)
	ad := oci.New(core.AdapterDeps{Catalog: u.cat, Blobs: u.blobs, Audit: audit.New(u.cat.pool)}, u.cat,
		oci.WithUpstream(up, f), oci.WithMode(mode), oci.WithBaseURL(publicURL))
	mux := http.NewServeMux()
	ad.Mount(mux)
	srv := httptest.NewServer(mux)
	u.t.Cleanup(srv.Close)
	return srv
}

func clientRef(srv *httptest.Server, tag string) name.Reference {
	host := strings.TrimPrefix(srv.URL, "http://")
	r, err := name.ParseReference(host+"/prod/"+logicalHost+"/"+fakeupstream.OCIRepo+":"+tag, name.Insecure)
	if err != nil {
		panic(err)
	}
	return r
}

func TestEnforceBlockedMessageAndLog(t *testing.T) {
	u := newUpEnv(t)
	_, err := u.ad.FetchUpstream(ctx, u.key("v1"))
	ok(t, err)
	srv := u.modeServer(blocked.Enforce)

	_, err = remote.Get(clientRef(srv, "v1"))
	want := publicURL + "/requests/new?feed=prod&format=oci&package=" + logicalHost + "%2F" + strings.ReplaceAll(fakeupstream.OCIRepo, "/", "%2F") + "&version=" + strings.Replace(u.fake.Digests["v1"].String(), ":", "%3A", 1)
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("remote.Get error = %v, want it to contain %s", err, want)
	}
	st := must(u.cat.MostBlocked(ctx, core.BlockedFilter{}))
	if len(st) != 1 || st[0].Count != 1 || st[0].WouldBlock || st[0].Feed != "prod" || st[0].Ref.Format != core.FormatOCI {
		t.Fatalf("stats = %+v", st)
	}
}

func TestShadowServesAndLogsWouldBlock(t *testing.T) {
	u := newUpEnv(t)
	srv := u.modeServer(blocked.Shadow)

	desc, err := remote.Get(clientRef(srv, "v1"))
	ok(t, err)
	if desc.Digest != u.fake.Digests["v1"] {
		t.Fatalf("digest %s, want %s", desc.Digest, u.fake.Digests["v1"])
	}
	img, err := desc.Image()
	ok(t, err)
	for _, l := range must(img.Layers()) {
		rc, err := l.Compressed()
		ok(t, err)
		_ = rc.Close()
	}
	st := must(u.cat.MostBlocked(ctx, core.BlockedFilter{WouldBlock: true}))
	if len(st) != 1 || !st[0].WouldBlock || st[0].Count != 1 || st[0].Version != "v1" {
		t.Fatalf("stats = %+v", st)
	}
	v := must(u.cat.GetVersion(ctx, u.key(desc.Digest.String())))
	if v.State == core.StateApproved || v.Digest == "" {
		t.Fatalf("version = %+v (must be pinned, not approved)", v)
	}
}
