//go:build integration

package app_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/BlackWebWolf/yardlock/internal/app"
	"github.com/BlackWebWolf/yardlock/internal/auth"
	"github.com/BlackWebWolf/yardlock/internal/config"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/testutil"
	"github.com/BlackWebWolf/yardlock/internal/testutil/fakeupstream"
)

const ociLogical = "fake.registry.test"

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func newToken(t *testing.T, s *auth.MemTokenStore, p core.Principal) string {
	tok, err := auth.GenerateToken()
	must(t, err)
	must(t, s.Put(context.Background(), auth.TokenRecord{Hash: auth.HashToken(tok), Principal: p}))
	return tok
}

func writeFile(t *testing.T, dir, name, body string) string {
	p := filepath.Join(dir, name)
	must(t, os.MkdirAll(filepath.Dir(p), 0o755))
	must(t, os.WriteFile(p, []byte(body), 0o600))
	return p
}

// TestSmoke runs the real serve, jobs and scan wiring against Postgres, SeaweedFS and fake upstreams.
func TestSmoke(t *testing.T) {
	ctx := t.Context()
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	dsn := testutil.StartPostgres(t)
	endpoint, ak, sk := testutil.StartS3(t)
	endpoint = "http://" + endpoint
	t.Setenv("AWS_ACCESS_KEY_ID", ak)
	t.Setenv("AWS_SECRET_ACCESS_KEY", sk)
	s3c := awss3.New(awss3.Options{Region: "us-east-1", Credentials: credentials.NewStaticCredentialsProvider(ak, sk, ""),
		BaseEndpoint: aws.String(endpoint), UsePathStyle: true})
	_, err := s3c.CreateBucket(ctx, &awss3.CreateBucketInput{Bucket: aws.String("yardlock")})
	must(t, err)

	tf, npmUp, ociUp, files := fakeupstream.NewTerraform(t), fakeupstream.NewNPM(t), fakeupstream.NewOCI(t), fakeupstream.NewFiles(t)

	dir := t.TempDir()
	_, priv, err := ed25519.GenerateKey(nil)
	must(t, err)
	anchorPub, anchorPriv, err := ed25519.GenerateKey(nil)
	must(t, err)
	anchorKeyFile := writeFile(t, dir, "anchor.key", hex.EncodeToString(anchorPriv.Seed()))
	rawFile := writeFile(t, dir, "raw.json", fmt.Sprintf(`[{"package":"acme/tool","url":"%[1]s/tool-{version}-{os}-{arch}",
		"checksum":"%[1]s/tool-{version}-{os}-{arch}.sha256","platforms":[{"os":"linux","arch":"amd64"}]}]`, files.URL))
	webDir := filepath.Join(dir, "web")
	writeFile(t, webDir, "index.html", "<!doctype html><title>yardlock</title>")
	writeFile(t, webDir, "assets/app-1234.js", "console.log(1)")
	// The standard policy with integrity as the only required scanner: this test has no trivy/osv binaries.
	std, err := os.ReadFile("../../examples/policy/standard.yaml")
	must(t, err)
	policyFile := writeFile(t, dir, "policy.yaml", regexp.MustCompile(`(?s)\nrequired_scanners:.*?\n\n`).ReplaceAllString(string(std),
		"\nrequired_scanners: {oci: [integrity], npm: [integrity], terraform: [integrity], raw: [integrity], go: [integrity], terraform-module: [integrity], helm: [integrity]}\n\n"))

	ts := httptest.NewUnstartedServer(nil)
	publicURL := "http://" + ts.Listener.Addr().String()
	env := map[string]string{
		// Every process runs as its own restricted role (B1/B5); migrate creates them from these DSNs.
		"YARDLOCK_DATABASE_DSN_MIGRATE": dsn, "YARDLOCK_DATABASE_DSN_GATEWAY": withUser(t, dsn, "yardlock_gateway"),
		"YARDLOCK_DATABASE_DSN_JOBS": withUser(t, dsn, "yardlock_jobs"), "YARDLOCK_DATABASE_DSN_SCAN": withUser(t, dsn, "yardlock_scan"),
		"YARDLOCK_DATABASE_DSN_AUDIT":    withUser(t, dsn, "yardlock_audit"),
		"YARDLOCK_AUDIT_ANCHOR_KEY_FILE": anchorKeyFile, "YARDLOCK_AUDIT_ANCHOR_TRUSTED_KEYS": hex.EncodeToString(anchorPub),
		"YARDLOCK_PUBLIC_URL": publicURL, "YARDLOCK_POLICY_FILE": policyFile,
		"YARDLOCK_BLOB_BACKEND": "s3", "YARDLOCK_S3_BUCKET": "yardlock", "YARDLOCK_S3_ENDPOINT": endpoint,
		"YARDLOCK_OCI_TOKEN_KEY":      base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)),
		"YARDLOCK_OCI_ENDPOINTS":      ociLogical + "=" + ociUp.Host,
		"YARDLOCK_TERRAFORM_UPSTREAM": tf.URL, "YARDLOCK_NPM_UPSTREAM": npmUp.URL, "YARDLOCK_NPM_ALLOW_UNSIGNED": "true",
		"YARDLOCK_UPSTREAM_ALLOW_CIDRS": "127.0.0.0/8,::1", "YARDLOCK_UPSTREAM_ALLOW_HTTP_HOSTS": "127.0.0.1,localhost,::1",
		"YARDLOCK_RAW_ARTIFACTS_FILE": rawFile, "YARDLOCK_WEB_DIR": webDir,
		"YARDLOCK_SCAN_KEY": hex.EncodeToString(priv.Seed()), "YARDLOCK_SCANNERS": "noop,integrity", "YARDLOCK_EVALUATE_POLL_INTERVAL": "250ms",
		"YARDLOCK_SCAN_TRUSTED_KEYS": hex.EncodeToString(priv.Public().(ed25519.PublicKey)),
		"YARDLOCK_LISTEN_ADDR":       "127.0.0.1:0", "YARDLOCK_METRICS_ADDR": "127.0.0.1:1",
	}
	cfg, err := config.Load(func(k string) string { return env[k] })
	must(t, err)

	must(t, app.Migrate(ctx, cfg))
	must(t, app.Migrate(ctx, cfg)) // idempotent
	pool, err := pgxpool.New(ctx, dsn)
	must(t, err)
	t.Cleanup(pool.Close)
	_, err = pool.Exec(ctx, `UPDATE feeds SET approver_groups = '{approvers}'`)
	must(t, err)

	tokens := auth.NewMemTokenStore()
	requester := newToken(t, tokens, core.Principal{Subject: "token:dev", Groups: []string{"devs"}})
	approver := newToken(t, tokens, core.Principal{Subject: "token:lead", Groups: []string{"approvers"}})

	g, err := app.NewGateway(ctx, cfg, log, app.GatewayOptions{Tokens: tokens})
	must(t, err)
	ts.Config.Handler = g.Handler()
	ts.Start()
	t.Cleanup(ts.Close)
	g.Start(ctx)
	t.Cleanup(g.Close)

	jobs, err := app.NewWorker(ctx, cfg, log, config.RoleJobs, app.WorkerOptions{})
	must(t, err)
	must(t, jobs.Start(ctx))
	t.Cleanup(func() { _ = jobs.Stop(context.WithoutCancel(ctx)) })
	scanner, err := app.NewWorker(ctx, cfg, log, config.RoleScan, app.WorkerOptions{})
	must(t, err)
	must(t, scanner.Start(ctx))
	t.Cleanup(func() { _ = scanner.Stop(context.WithoutCancel(ctx)) })

	call := func(method, path, tok string, body any) (int, []byte, http.Header) {
		t.Helper()
		var r io.Reader
		if body != nil {
			b, err := json.Marshal(body)
			must(t, err)
			r = bytes.NewReader(b)
		}
		req, err := http.NewRequestWithContext(ctx, method, publicURL+path, r)
		must(t, err)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := http.DefaultClient.Do(req)
		must(t, err)
		defer func() { _ = resp.Body.Close() }()
		b, err := io.ReadAll(resp.Body)
		must(t, err)
		return resp.StatusCode, b, resp.Header
	}

	if code, _, _ := call("GET", "/readyz", "", nil); code != 200 {
		t.Fatalf("readyz = %d", code)
	}
	if code, b, h := call("GET", "/requests/new", "", nil); code != 200 || !strings.Contains(string(b), "yardlock") || h.Get("Cache-Control") != "no-cache" {
		t.Fatalf("spa fallback = %d %q %v", code, b, h)
	}
	for _, p := range []string{"/packages/npm/tiny-a", "/packages/oci/docker.io%2Flibrary%2Fnode", "/requests/10", "/approvals", "/admin/users"} {
		if code, b, h := call("GET", p, "", nil); code != 200 || !strings.Contains(string(b), "yardlock") || !strings.Contains(h.Get("Content-Type"), "text/html") {
			t.Fatalf("deep link %s = %d %q %v", p, code, b, h)
		}
	}
	if _, _, h := call("GET", "/assets/app-1234.js", "", nil); !strings.Contains(h.Get("Cache-Control"), "immutable") {
		t.Fatalf("asset cache = %v", h)
	}
	if code, b, _ := call("GET", "/api/v1/requests", "", nil); code != 401 || !strings.Contains(string(b), "unauthenticated") {
		t.Fatalf("anonymous api = %d %s", code, b)
	}
	if code, _, _ := call("GET", "/prod/npm/tiny-a", "", nil); code != 401 {
		t.Fatalf("anonymous npm = %d", code)
	}

	keys := map[core.Format]core.VersionKey{
		core.FormatTerraform: {Ref: core.PackageRef{Format: core.FormatTerraform, Name: fakeupstream.TerraformNamespace + "/" + fakeupstream.TerraformType}, Version: "1.0.0"},
		core.FormatNPM:       {Ref: core.PackageRef{Format: core.FormatNPM, Name: "tiny-a"}, Version: "1.0.0"},
		core.FormatOCI:       {Ref: core.PackageRef{Format: core.FormatOCI, Name: ociLogical + "/" + fakeupstream.OCIRepo}, Version: "v1"},
		core.FormatRaw:       {Ref: core.PackageRef{Format: core.FormatRaw, Name: "acme/tool"}, Version: "1.0.0"},
	}

	// Discovery only: a request can name versions the catalog already knows. Terraform and raw have no
	// metadata crawl yet, and an OCI tag names no version until upstream resolves it to a digest.
	for _, f := range []core.Format{core.FormatTerraform, core.FormatRaw} {
		_, err := g.Catalog.UpsertPackage(ctx, keys[f].Ref, "https://upstream.test")
		must(t, err)
		_, err = g.Catalog.DiscoverVersion(ctx, core.Version{Ref: keys[f].Ref, Name: keys[f].Version})
		must(t, err)
	}
	if code, _, _ := call("GET", "/prod/npm/tiny-a", requester, nil); code != 404 && code != 200 {
		t.Fatalf("npm discovery = %d", code)
	}
	uv, err := jobs.Adapters[core.FormatOCI].FetchUpstream(ctx, keys[core.FormatOCI])
	must(t, err)
	ociVersion, err := g.Catalog.GetVersion(ctx, core.VersionKey{Ref: keys[core.FormatOCI].Ref, Version: uv.Name})
	must(t, err)

	createRequest := func(target string, fs ...core.Format) int64 {
		t.Helper()
		var items []map[string]string
		for _, f := range fs {
			items = append(items, map[string]string{"format": string(f), "package": keys[f].Ref.Name, "version": keys[f].Version})
		}
		code, b, _ := call("POST", "/api/v1/requests", requester, map[string]any{"items": items, "target": target, "reason": "smoke " + target})
		if code != 201 {
			t.Fatalf("create %s request = %d %s", target, code, b)
		}
		var created struct {
			ID int64 `json:"id"`
		}
		must(t, json.Unmarshal(b, &created))
		return created.ID
	}
	versionOf := func(f core.Format) core.Version {
		t.Helper()
		v, err := g.Catalog.GetVersion(ctx, core.VersionKey{Ref: keys[f].Ref, Version: keys[f].Version})
		if f == core.FormatOCI {
			v, err = g.Catalog.GetVersionByID(ctx, ociVersion.ID)
		}
		must(t, err)
		return v
	}

	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		evs, _, _ := g.Catalog.ListAuditEvents(context.WithoutCancel(ctx), core.AuditFilter{Page: core.Page{Limit: 60}})
		for _, e := range evs {
			t.Logf("audit %s %s %s %v", e.Action, e.Subject, e.Actor, e.Data)
		}
		r, _ := g.Catalog.GetRequest(context.WithoutCancel(ctx), 1)
		for _, it := range r.Items {
			t.Logf("item %s %+v", it.Key, it.Outcome)
		}
		sv, _ := g.Catalog.ListScans(context.WithoutCancel(ctx), 3)
		t.Logf("scans %+v", sv)
	})
	sandboxReq := createRequest("sandbox", core.FormatTerraform, core.FormatRaw)
	prodReq := createRequest("prod", core.FormatNPM, core.FormatOCI)

	for _, f := range []core.Format{core.FormatTerraform, core.FormatRaw} {
		waitFor(t, string(f)+" auto-approved and promoted", func() bool {
			v := versionOf(f)
			return v.State == core.StateApproved && !v.BlobsPending
		})
		sv, err := g.Catalog.ListScans(ctx, versionOf(f).ID)
		must(t, err)
		if len(sv) == 0 || sv[0].Status != core.VerdictPass {
			t.Fatalf("%s scans = %+v", f, sv)
		}
	}
	waitFor(t, "sandbox request decided", func() bool {
		r, err := g.Catalog.GetRequest(ctx, core.ID(sandboxReq))
		must(t, err)
		return r.Status == core.RequestDecided
	})
	// Its sandbox step: the policy reviews npm and auto-approves the image.
	waitFor(t, "npm needs review", func() bool { return versionOf(core.FormatNPM).State == core.StateNeedsReview })
	waitFor(t, "oci approved in sandbox", func() bool { return versionOf(core.FormatOCI).State == core.StateApproved })
	for _, f := range []core.Format{core.FormatNPM, core.FormatOCI} {
		if v := versionOf(f); v.Digest == "" {
			t.Fatalf("%s digest not pinned", f)
		}
	}
	if r, err := g.Catalog.GetRequest(ctx, core.ID(prodReq)); err != nil || r.Status != core.RequestReview || r.Items[0].Outcome == nil || r.Items[0].Outcome.Kind != core.OutcomeNeedsReview {
		t.Fatalf("prod request = %+v %v", r, err)
	}
	if files, err := g.Catalog.ListFiles(ctx, versionOf(core.FormatTerraform).ID); err != nil || len(files) != 2 {
		t.Fatalf("terraform files = %v %v", files, err)
	}

	if code, b, _ := call("POST", fmt.Sprintf("/api/v1/requests/%d/decision", prodReq), requester, map[string]any{"kind": "approve", "reason": "self"}); code != 403 {
		t.Fatalf("self approval = %d %s", code, b)
	}
	if code, b, _ := call("POST", fmt.Sprintf("/api/v1/requests/%d/decision", prodReq), approver, map[string]any{"kind": "approve", "reason": "smoke ok"}); code != 200 {
		t.Fatalf("approve = %d %s", code, b)
	}
	// The request goes sandbox, staging, prod: each next step appears once the previous feed approved, and is decided there.
	waitFor(t, "prod request decided feed by feed", func() bool {
		r, err := g.Catalog.GetRequest(ctx, core.ID(prodReq))
		must(t, err)
		if r.Status == core.RequestDecided {
			return true
		}
		if slices.ContainsFunc(r.Items, func(it core.RequestItem) bool { return it.Status == core.ItemPending }) {
			call("POST", fmt.Sprintf("/api/v1/requests/%d/decision", prodReq), approver, map[string]any{"kind": "approve", "reason": "step ok"})
		}
		return false
	})
	if r, err := g.Catalog.GetRequest(ctx, core.ID(prodReq)); err != nil || len(r.Items) != 6 ||
		slices.ContainsFunc(r.Items, func(it core.RequestItem) bool { return it.Status != core.ItemApproved }) {
		t.Fatalf("prod request steps = %+v %v", r.Items, err)
	}
	if code, b, _ := call("GET", fmt.Sprintf("/api/v1/requests/%d", prodReq), approver, nil); code != 200 || !strings.Contains(string(b), "signature_valid\":true") {
		t.Fatalf("request detail = %d %s", code, b)
	}
	for _, f := range []core.Format{core.FormatNPM, core.FormatOCI} {
		waitFor(t, string(f)+" promote job", func() bool {
			cur := versionOf(f)
			return cur.State == core.StateApproved && !cur.BlobsPending
		})
	}
	versions := map[core.Format]core.Version{core.FormatOCI: versionOf(core.FormatOCI)}

	tfPath := "/sandbox/terraform/providers/registry.terraform.io/" + keys[core.FormatTerraform].Ref.Name + "/index.json"
	if code, b, _ := call("GET", tfPath, approver, nil); code != 200 || !strings.Contains(string(b), `"1.0.0"`) {
		t.Fatalf("terraform index = %d %s", code, b)
	}
	if code, b, _ := call("GET", "/prod/npm/tiny-a", requester, nil); code != 200 || !strings.Contains(string(b), `"1.0.0"`) || strings.Contains(string(b), `"2.0.0"`) {
		t.Fatalf("npm packument = %d %s", code, b)
	}
	if code, _, _ := call("GET", "/sandbox/raw/acme/tool/1.0.0/"+fakeupstream.FileName, requester, nil); code != 200 {
		t.Fatalf("raw file = %d", code)
	}
	ref, err := name.ParseReference(ts.Listener.Addr().String() + "/prod/" + ociLogical + "/" + fakeupstream.OCIRepo + "@" + versions[core.FormatOCI].Name)
	must(t, err)
	if _, err := remote.Get(ref, remote.WithContext(ctx)); err == nil {
		t.Fatal("anonymous OCI pull succeeded")
	}
	desc, err := remote.Get(ref, remote.WithContext(ctx), remote.WithAuth(&authn.Basic{Username: "ci", Password: requester}))
	must(t, err)
	if desc.Digest.String() != versions[core.FormatOCI].Name {
		t.Fatalf("oci digest %s, want %s", desc.Digest, versions[core.FormatOCI].Name)
	}

	a, wrote, err := app.AuditAnchor(ctx, cfg, time.Now())
	must(t, err)
	if !wrote || a.Seq == 0 {
		t.Fatalf("anchor = %+v wrote=%v", a, wrote)
	}
	rep, err := app.AuditVerify(ctx, cfg, 1, 0, true)
	must(t, err)
	if rep.Anchors != 1 || rep.AnchoredTo != a.Seq {
		t.Fatalf("verify against anchors = %+v", rep)
	}
}

// withUser returns dsn connecting as role with password role+"-pw".
func withUser(t *testing.T, dsn, role string) string {
	u, err := url.Parse(dsn)
	must(t, err)
	u.User = url.UserPassword(role, role+"-pw")
	return u.String()
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(200 * time.Millisecond)
	}
}
