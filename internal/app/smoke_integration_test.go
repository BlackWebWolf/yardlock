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
	keyFile := writeFile(t, dir, "scan.key", hex.EncodeToString(priv.Seed()))
	anchorPub, anchorPriv, err := ed25519.GenerateKey(nil)
	must(t, err)
	anchorKeyFile := writeFile(t, dir, "anchor.key", hex.EncodeToString(anchorPriv.Seed()))
	rawFile := writeFile(t, dir, "raw.json", fmt.Sprintf(`[{"package":"acme/tool","url":"%[1]s/tool-{version}-{os}-{arch}",
		"checksum":"%[1]s/tool-{version}-{os}-{arch}.sha256","platforms":[{"os":"linux","arch":"amd64"}]}]`, files.URL))
	webDir := filepath.Join(dir, "web")
	writeFile(t, webDir, "index.html", "<!doctype html><title>yardlock</title>")
	writeFile(t, webDir, "assets/app-1234.js", "console.log(1)")
	policyFile, err := filepath.Abs("../../examples/policy/standard.yaml")
	must(t, err)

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
		"YARDLOCK_RAW_ARTIFACTS_FILE": rawFile, "YARDLOCK_WEB_DIR": webDir,
		"YARDLOCK_SCAN_KEY_FILE": keyFile, "YARDLOCK_SCANNERS": "noop,integrity",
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
	if _, _, h := call("GET", "/assets/app-1234.js", "", nil); !strings.Contains(h.Get("Cache-Control"), "immutable") {
		t.Fatalf("asset cache = %v", h)
	}
	if code, b, _ := call("GET", "/api/v1/requests", "", nil); code != 401 || !strings.Contains(string(b), "unauthenticated") {
		t.Fatalf("anonymous api = %d %s", code, b)
	}
	if code, _, _ := call("GET", "/prod/npm/tiny-a", "", nil); code != 401 {
		t.Fatalf("anonymous npm = %d", code)
	}

	t.Log("SKIP (no fetch job handler on main yet): ingest runs FetchUpstream directly instead of a JobFetch")
	keys := map[core.Format]core.VersionKey{
		core.FormatTerraform: {Ref: core.PackageRef{Format: core.FormatTerraform, Name: fakeupstream.TerraformNamespace + "/" + fakeupstream.TerraformType}, Version: "1.0.0"},
		core.FormatNPM:       {Ref: core.PackageRef{Format: core.FormatNPM, Name: "tiny-a"}, Version: "1.0.0"},
		core.FormatOCI:       {Ref: core.PackageRef{Format: core.FormatOCI, Name: ociLogical + "/" + fakeupstream.OCIRepo}, Version: "v1"},
		core.FormatRaw:       {Ref: core.PackageRef{Format: core.FormatRaw, Name: "acme/tool"}, Version: "1.0.0"},
	}
	versions := map[core.Format]core.Version{}
	var items []map[string]string
	for f, k := range keys {
		uv, err := jobs.Adapters[f].FetchUpstream(ctx, k)
		if err != nil {
			t.Fatalf("%s fetch: %v", f, err)
		}
		v, err := g.Catalog.GetVersion(ctx, core.VersionKey{Ref: k.Ref, Version: uv.Name})
		must(t, err)
		if v.Digest == "" {
			t.Logf("SKIP (%s ingest does not pin versions.digest yet): pinning the first file here", f)
			must(t, g.Catalog.PinFile(ctx, v.ID, uv.Files[0]))
			if f == core.FormatTerraform {
				must(t, g.Catalog.PutFiles(ctx, v.ID, uv.Files[1:]))
			}
			v, err = g.Catalog.GetVersionByID(ctx, v.ID)
			must(t, err)
		}
		versions[f] = v
		items = append(items, map[string]string{"format": string(f), "package": k.Ref.Name, "version": k.Version})
	}

	code, b, _ := call("POST", "/api/v1/requests", requester, map[string]any{"items": items, "feeds": []string{"prod"}, "reason": "smoke"})
	if code != 201 {
		t.Fatalf("create request = %d %s", code, b)
	}
	var created struct {
		ID int64 `json:"id"`
	}
	must(t, json.Unmarshal(b, &created))

	t.Log("SKIP (no evaluate pipeline on main yet): driving versions requested -> quarantined -> needs_review via the catalog")
	for f, v := range versions {
		for _, step := range [][2]core.VersionState{{core.StateDiscovered, core.StateRequested}, {core.StateRequested, core.StateQuarantined}} {
			_, err := g.Catalog.Transition(ctx, core.TransitionInput{VersionID: v.ID, From: step[0], To: step[1], Actor: core.Principal{Subject: "system:smoke"}})
			must(t, err)
		}
		must(t, g.Queue.Enqueue(ctx, core.Job{Kind: core.JobScan, VersionID: v.ID}, core.EnqueueOpts{}))
		waitFor(t, string(f)+" scan verdict", func() bool {
			sv, err := g.Catalog.ListScans(ctx, v.ID)
			must(t, err)
			return len(sv) > 0
		})
		_, err := g.Catalog.Transition(ctx, core.TransitionInput{VersionID: v.ID, From: core.StateQuarantined, To: core.StateNeedsReview, Actor: core.Principal{Subject: "system:smoke"}})
		must(t, err)
	}

	if code, b, _ := call("POST", fmt.Sprintf("/api/v1/requests/%d/decision", created.ID), requester, map[string]any{"kind": "approve", "reason": "self"}); code != 403 {
		t.Fatalf("self approval = %d %s", code, b)
	}
	if code, b, _ := call("POST", fmt.Sprintf("/api/v1/requests/%d/decision", created.ID), approver, map[string]any{"kind": "approve", "reason": "smoke ok"}); code != 200 {
		t.Fatalf("approve = %d %s", code, b)
	}
	if code, b, _ := call("GET", fmt.Sprintf("/api/v1/requests/%d", created.ID), approver, nil); code != 200 || !strings.Contains(string(b), "signature_valid\":true") {
		t.Fatalf("request detail = %d %s", code, b)
	}
	for f, v := range versions {
		waitFor(t, string(f)+" promote job", func() bool {
			cur, err := g.Catalog.GetVersionByID(ctx, v.ID)
			must(t, err)
			return cur.State == core.StateApproved && !cur.BlobsPending
		})
	}

	tfPath := "/prod/terraform/providers/registry.terraform.io/" + keys[core.FormatTerraform].Ref.Name + "/index.json"
	if code, b, _ := call("GET", tfPath, approver, nil); code != 200 || !strings.Contains(string(b), `"1.0.0"`) {
		t.Fatalf("terraform index = %d %s", code, b)
	}
	if code, b, _ := call("GET", "/prod/npm/tiny-a", requester, nil); code != 200 || !strings.Contains(string(b), `"1.0.0"`) || strings.Contains(string(b), `"2.0.0"`) {
		t.Fatalf("npm packument = %d %s", code, b)
	}
	if code, _, _ := call("GET", "/prod/raw/acme/tool/1.0.0/"+fakeupstream.FileName, requester, nil); code != 200 {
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
