//go:build integration

package tfmodule_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/blocked"
	"github.com/BlackWebWolf/yardlock/internal/formats/tfmodule"
	"github.com/BlackWebWolf/yardlock/internal/scan/integrity"
)

const netAPI = "/prod/terraform-module/v1/acme/net/aws/"

type versionsDoc struct {
	Modules []struct {
		Versions []struct {
			Version string `json:"version"`
		} `json:"versions"`
	} `json:"modules"`
}

func versionNames(t *testing.T, body []byte) []string {
	t.Helper()
	var d versionsDoc
	check(t, json.Unmarshal(body, &d))
	var out []string
	for _, m := range d.Modules {
		for _, v := range m.Versions {
			out = append(out, v.Version)
		}
	}
	return out
}

// archiveOf follows /download like terraform: X-Terraform-Get is the archive URL plus "//<module dir>".
func archiveOf(t *testing.T, base, path string) (string, string) {
	t.Helper()
	code, hdr, body := get(t, base+path, true)
	if code != http.StatusNoContent {
		t.Fatalf("download %s = %d %s", path, code, body)
	}
	loc := hdr.Get("X-Terraform-Get")
	i := strings.Index(strings.TrimPrefix(loc, "http://"), "//")
	if i < 0 {
		return loc, ""
	}
	i += len("http://")
	return loc[:i], loc[i+2:]
}

func (e *env) scan(v core.Version) core.ScanVerdict {
	e.t.Helper()
	files, err := e.cat.ListFiles(ctx, v.ID)
	check(e.t, err)
	a := core.Artifact{Version: v, Files: files, Open: func(ctx context.Context, f core.VersionFile) (io.ReadCloser, error) {
		info, err := e.blobs.Stat(ctx, f.Digest)
		if err != nil {
			return nil, err
		}
		rc, _, err := e.blobs.Get(ctx, info.Zone, f.Digest)
		return rc, err
	}}
	verdict, err := integrity.New(integrity.Config{Source: e.prov}).Scan(ctx, a)
	check(e.t, err)
	return verdict
}

func TestBlockedThenApproved(t *testing.T) {
	e := newEnv(t)
	if code, _, _ := get(t, e.srv.URL+netAPI+"versions", false); code != http.StatusUnauthorized {
		t.Fatalf("registry route without credentials = %d", code)
	}
	code, hdr, body := get(t, e.srv.URL+netAPI+"versions", true)
	if code != http.StatusNotFound || !strings.Contains(hdr.Get("X-Yardlock-Request-URL"), "format=terraform-module") {
		t.Fatalf("versions before approval = %d %s", code, body)
	}

	v1 := e.fetchApprove("acme/net/aws", "1.0.0", "prod")
	if v1.Digest != digestOf(e.net1) {
		t.Fatalf("pinned digest %s, archive %s", v1.Digest, digestOf(e.net1))
	}
	if _, err := e.worker.FetchUpstream(ctx, key("acme/net/aws", "2.0.0")); err != nil {
		t.Fatalf("fetch 2.0.0 (json location, relative, ?archive=): %v", err)
	}

	code, _, body = get(t, e.srv.URL+netAPI+"versions", true)
	if got := versionNames(t, body); code != 200 || len(got) != 1 || got[0] != "1.0.0" {
		t.Fatalf("versions = %d %v", code, got)
	}

	code, hdr, body = get(t, e.srv.URL+netAPI+"2.0.0/download", true)
	want := "/requests/new?feed=prod&format=terraform-module&package=acme%2Fnet%2Faws&version=2.0.0"
	if code != http.StatusForbidden || !strings.Contains(string(body), want) || !strings.HasSuffix(hdr.Get("X-Yardlock-Request-URL"), want) {
		t.Fatalf("unapproved download = %d %s", code, body)
	}
	st, err := e.cat.MostBlocked(ctx, core.BlockedFilter{})
	check(t, err)
	var recorded bool
	for _, s := range st {
		recorded = recorded || (s.Ref.Format == core.FormatTerraformModule && s.Version == "2.0.0" && !s.WouldBlock && s.Feed == "prod")
	}
	if !recorded {
		t.Fatalf("blocked stats = %+v", st)
	}

	archiveURL, dir := archiveOf(t, e.srv.URL, netAPI+"1.0.0/download")
	if !strings.HasPrefix(archiveURL, e.srv.URL+"/prod/terraform-module/archive/") || dir != "modules/net" {
		t.Fatalf("X-Terraform-Get = %s // %s", archiveURL, dir)
	}
	code, _, body = get(t, archiveURL, false)
	if code != 200 || !bytes.Equal(body, e.net1) {
		t.Fatalf("archive = %d (%d bytes)", code, len(body))
	}
	if n := e.count(`SELECT count(*) FROM pull_log WHERE version_id = $1 AND served`, v1.ID); n != 1 {
		t.Fatalf("served pulls = %d", n)
	}
	if code, _, _ := get(t, strings.Replace(archiveURL, "/prod/", "/staging/", 1), false); code != http.StatusForbidden {
		t.Fatalf("archive URL replayed against another feed = %d", code)
	}
	if code, _, _ := get(t, strings.Replace(archiveURL, ".e.", ".s.", 1), false); code != http.StatusForbidden {
		t.Fatalf("archive URL with flipped mode = %d", code)
	}
	e.now = e.now.Add(tfmodule.ArchiveURLTTL + time.Minute)
	if code, _, _ := get(t, archiveURL, false); code != http.StatusForbidden {
		t.Fatalf("expired archive URL = %d", code)
	}

	b, err := e.prov.TerraformModule(ctx, v1)
	check(t, err)
	src, err := tfmodule.ParseSource(b)
	check(t, err)
	if src.ArchiveDigest != v1.Digest || src.Root != "modules/net" || !strings.HasSuffix(src.DownloadURL, "/v1/modules/acme/net/aws/1.0.0/download") {
		t.Fatalf("source record = %+v", src)
	}
	if vd := e.scan(v1); vd.Status != core.VerdictPass {
		t.Fatalf("integrity = %s %s %+v", vd.Status, vd.Summary, vd.Findings)
	}
}

func TestRevokedAfterHandOut(t *testing.T) {
	e := newEnv(t)
	v := e.fetchApprove("acme/net/aws", "1.0.0", "prod")
	archiveURL, _ := archiveOf(t, e.srv.URL, netAPI+"1.0.0/download")
	f, err := e.cat.GetFeed(ctx, "prod")
	check(t, err)
	check(t, e.cat.RevokeInFeed(ctx, f.ID, v.ID, e.now))
	if code, _, body := get(t, archiveURL, false); code != http.StatusForbidden {
		t.Fatalf("archive after revoke = %d %s", code, body)
	}
}

// A re-tagged upstream ref is reported, and the version keeps serving the bytes that were approved.
func TestGitHubRetagKeepsPinnedArchive(t *testing.T) {
	e := newEnv(t)
	v := e.fetchApprove("acme/vpc/aws", "3.0.0", "prod")
	b, err := e.prov.TerraformModule(ctx, v)
	check(t, err)
	src, err := tfmodule.ParseSource(b)
	check(t, err)
	if src.Commit != commitA || src.Root != "terraform-aws-vpc-3.0.0" || src.Repository != "github.com/acme/terraform-aws-vpc" ||
		src.ArchiveURL != "https://codeload.github.com/acme/terraform-aws-vpc/tar.gz/v3.0.0" {
		t.Fatalf("source record = %+v", src)
	}

	evil := tarGz(t, commitB, map[string]string{"terraform-aws-vpc-3.0.0/main.tf": "resource \"null_resource\" \"x\" {}\n"})
	e.reg.set("acme/vpc/aws@3.0.0", "git::https://github.com/acme/terraform-aws-vpc?ref=v3.0.0", "/codeload/acme/terraform-aws-vpc/tar.gz/v3.0.0", evil)
	if _, err := e.worker.FetchUpstream(ctx, key("acme/vpc/aws", "3.0.0")); err != nil {
		t.Fatalf("re-fetch: %v", err)
	}
	const changed = `SELECT count(*) FROM audit_events WHERE action = 'version.source_changed' AND subject = $1
		AND data->>'pinned_commit' = $2 AND data->>'live_commit' = $3`
	if n := e.count(changed, "version:terraform-module:acme/vpc/aws@3.0.0", commitA, commitB); n != 1 {
		t.Fatalf("version.source_changed events = %d", n)
	}
	if n := e.count(`SELECT count(*) FROM version_provenance WHERE version_id = $1 AND kind = 'tf_module_source'`, v.ID); n != 1 {
		t.Fatalf("source records = %d", n)
	}
	cur, err := e.cat.GetVersionByID(ctx, v.ID)
	check(t, err)
	if cur.Digest != v.Digest {
		t.Fatalf("digest moved: %s -> %s", v.Digest, cur.Digest)
	}
	archiveURL, dir := archiveOf(t, e.srv.URL, "/prod/terraform-module/v1/acme/vpc/aws/3.0.0/download")
	if dir != "terraform-aws-vpc-3.0.0" {
		t.Fatalf("module dir %q", dir)
	}
	if code, _, body := get(t, archiveURL, false); code != 200 || !bytes.Equal(body, e.vpc3) {
		t.Fatalf("archive after re-tag = %d, pinned bytes: %v", code, bytes.Equal(body, e.vpc3))
	}
	if vd := e.scan(cur); vd.Status != core.VerdictPass {
		t.Fatalf("integrity = %s %s", vd.Status, vd.Summary)
	}
}

func TestUnsupportedSourceRefused(t *testing.T) {
	e := newEnv(t)
	_, err := e.worker.FetchUpstream(ctx, key("acme/bucket/aws", "1.0.0"))
	if !errors.Is(err, tfmodule.ErrUnsupportedSource) || !errors.Is(err, core.ErrInvalid) || !strings.Contains(err.Error(), "s3") {
		t.Fatalf("err = %v", err)
	}
	if _, err := e.worker.FetchUpstream(ctx, key("acme/net/aws", "9.9.9")); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("unpublished version: %v", err)
	}
	if _, err := e.worker.Discover(ctx, key("Acme/Net/AWS", "1.0.0")); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("upper-case name: %v", err)
	}
	if v, err := e.worker.Discover(ctx, key("acme/net/aws", "1.0.0")); err != nil || v.State != core.StateDiscovered || v.Digest != "" {
		t.Fatalf("discover = %+v %v", v, err)
	}
}

func TestShadowServesAndRecords(t *testing.T) {
	e := newEnv(t)
	srv := e.gateway(blocked.Shadow)
	code, _, body := get(t, srv.URL+"/sandbox/terraform-module/v1/acme/net/aws/versions", true)
	if got := versionNames(t, body); code != 200 || len(got) != 2 {
		t.Fatalf("shadow versions = %d %v", code, got)
	}
	archiveURL, dir := archiveOf(t, srv.URL, "/sandbox/terraform-module/v1/acme/net/aws/2.0.0/download")
	if dir != "modules/net" || !strings.Contains(archiveURL, ".s.") {
		t.Fatalf("shadow X-Terraform-Get = %s // %s", archiveURL, dir)
	}
	if code, _, body := get(t, archiveURL, false); code != 200 || !bytes.Equal(body, e.net2) {
		t.Fatalf("shadow archive = %d", code)
	}
	st, err := e.cat.MostBlocked(ctx, core.BlockedFilter{WouldBlock: true})
	check(t, err)
	if len(st) != 1 || st[0].Version != "2.0.0" || st[0].Feed != "sandbox" {
		t.Fatalf("would-block stats = %+v", st)
	}
	// The shadow token does not serve through an enforce feed path.
	if code, _, _ := get(t, strings.Replace(archiveURL, "/sandbox/", "/prod/", 1), false); code != http.StatusForbidden {
		t.Fatalf("shadow token on prod = %d", code)
	}

	v, err := e.cat.GetVersion(ctx, key("acme/net/aws", "2.0.0"))
	check(t, err)
	for _, st := range [][2]core.VersionState{{core.StateDiscovered, core.StateRequested}, {core.StateRequested, core.StateQuarantined},
		{core.StateQuarantined, core.StateRejected}} {
		_, err = e.cat.Transition(ctx, core.TransitionInput{VersionID: v.ID, From: st[0], To: st[1], Actor: core.SystemPrincipal})
		check(t, err)
	}
	if code, _, _ := get(t, archiveURL, false); code != http.StatusForbidden {
		t.Fatalf("shadow archive of a rejected version = %d", code)
	}
	if code, _, _ := get(t, srv.URL+"/sandbox/terraform-module/v1/acme/net/aws/2.0.0/download", true); code != http.StatusForbidden {
		t.Fatalf("shadow download of a rejected version = %d", code)
	}
}

func TestDiscoveryDocument(t *testing.T) {
	e := newEnv(t)
	e.cfg.DefaultFeed = "prod"
	srv := e.gateway(blocked.Enforce)
	code, _, body := get(t, srv.URL+"/.well-known/terraform.json", true)
	if code != 200 || strings.TrimSpace(string(body)) != `{"modules.v1":"/prod/terraform-module/v1/"}` {
		t.Fatalf("discovery = %d %s", code, body)
	}
	if code, _, _ := get(t, e.srv.URL+"/.well-known/terraform.json", true); code != http.StatusNotFound {
		t.Fatalf("discovery without a default feed = %d", code)
	}
}
