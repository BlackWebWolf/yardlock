package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/riverqueue/river"

	"github.com/BlackWebWolf/yardlock/internal/api"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/terraform/upstream"
	"github.com/BlackWebWolf/yardlock/internal/pinning"
)

var update = flag.Bool("update", false, "regenerate golden files")

var t0 = time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)

type fakeQueue struct {
	mu   sync.Mutex
	jobs []core.Job
	opts []core.EnqueueOpts
}

func (q *fakeQueue) Enqueue(_ context.Context, j core.Job, o core.EnqueueOpts) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.jobs = append(q.jobs, j)
	q.opts = append(q.opts, o)
	return nil
}

func (q *fakeQueue) EnqueueTx(ctx context.Context, _ any, j core.Job, o core.EnqueueOpts) error {
	return q.Enqueue(ctx, j, o)
}

func newNotifier(t *testing.T, sinks ...SinkConfig) (*Notifier, *fakeQueue) {
	t.Helper()
	q := &fakeQueue{}
	n, err := New(Config{Queue: q, Sinks: sinks, BaseURL: "https://yardlock.example.com/", Now: func() time.Time { return t0 }})
	if err != nil {
		t.Fatal(err)
	}
	return n, q
}

var (
	pkgRef = core.PackageRef{Format: core.FormatNPM, Name: "lodash"}
	ver    = core.Version{ID: 7, Ref: pkgRef, Name: "4.17.21", ExpiresAt: ptr(t0.Add(14 * 24 * time.Hour))}
	alice  = core.Principal{Subject: "oidc:alice@example.com"}
	bob    = core.Principal{Subject: "oidc:bob@example.com"}
	req    = core.Request{
		ID: 42, Requester: alice, Reason: "need <fix> & more", Feeds: []string{"staging", "prod"},
		Items: []core.RequestItem{{ID: 1, VersionID: 7, Key: core.VersionKey{Ref: pkgRef, Version: "4.17.21"}}},
	}
)

func ptr[T any](v T) *T { return &v }

func events(t *testing.T) map[string]func(*Notifier) error {
	t.Helper()
	ctx := context.Background()
	return map[string]func(*Notifier) error{
		"request_created": func(n *Notifier) error { return n.OnRequestCreated(ctx, req) },
		"decided_approved": func(n *Notifier) error {
			return n.OnDecision(ctx, api.DecisionEvent{Version: ver, Request: &req, Decision: core.Decision{
				ID: 9, Kind: core.DecisionApprove, Decider: bob, Feeds: []string{"staging"}, Reason: "looks fine", ExpiresAt: ver.ExpiresAt,
			}})
		},
		"decided_rejected": func(n *Notifier) error {
			return n.OnDecision(ctx, api.DecisionEvent{Version: ver, Request: &req, Decision: core.Decision{
				ID: 10, Kind: core.DecisionReject, Decider: bob, Feeds: []string{"staging"}, Reason: "install script",
			}})
		},
		"decided_promoted": func(n *Notifier) error {
			return n.OnDecision(ctx, api.DecisionEvent{Version: ver, Decision: core.Decision{
				ID: 11, Kind: core.DecisionPromotion, Decider: bob, Feeds: []string{"prod"}, SourceFeed: "staging",
			}})
		},
		"expiring": func(n *Notifier) error { return n.VersionExpiring(ctx, ver) },
		"digest_mismatch": func(n *Notifier) error {
			return n.Alert(ctx, pinning.Mismatch{
				Format: core.FormatNPM, Subject: "npm:lodash@4.17.21", VersionID: 7, Path: "lodash-4.17.21.tgz",
				Expected: "sha256:aaaa", Actual: "sha256:bbbb",
			})
		},
		"signing_key_changed": func(n *Notifier) error {
			return n.SigningKeyChanged(ctx, &upstream.ErrSigningKeyChanged{Namespace: "hashicorp", Old: []string{"AAAA"}, New: []string{"BBBB"}})
		},
		"scan_failed": func(n *Notifier) error {
			return n.ScanFailed(ctx, ver, core.ScanVerdict{Scanner: "trivy", Status: core.VerdictError, Summary: "scanner crashed"})
		},
	}
}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	var buf bytes.Buffer
	if err := json.Indent(&buf, got, "", "  "); err != nil {
		t.Fatal(err)
	}
	buf.WriteByte('\n')
	path := filepath.Join("testdata", name+".golden.json")
	if *update {
		if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run with -update)", err)
	}
	if !bytes.Equal(want, buf.Bytes()) {
		t.Errorf("%s differs from golden:\n%s", name, buf.String())
	}
}

func TestPayloadGolden(t *testing.T) {
	for name, fire := range events(t) {
		t.Run(name, func(t *testing.T) {
			n, q := newNotifier(t, SinkConfig{Name: "s", Type: SinkSlack, URL: "https://x"})
			if err := fire(n); err != nil {
				t.Fatal(err)
			}
			if len(q.jobs) != 1 {
				t.Fatalf("jobs = %d", len(q.jobs))
			}
			var env envelope
			if err := json.Unmarshal([]byte(q.jobs[0].Notification.Body), &env); err != nil {
				t.Fatal(err)
			}
			slack, err := slackPayload(env.Event)
			if err != nil {
				t.Fatal(err)
			}
			hook, err := webhookBody(env.Event)
			if err != nil {
				t.Fatal(err)
			}
			golden(t, name+".slack", slack)
			golden(t, name+".webhook", hook)
		})
	}
}

func TestSlackCriticalMarker(t *testing.T) {
	b, _ := slackPayload(Event{Severity: SeverityCritical, Title: "x", OccurredAt: t0})
	if !strings.Contains(string(b), "CRITICAL") {
		t.Fatalf("no marker: %s", b)
	}
}

func TestSignatureVerifies(t *testing.T) {
	body := []byte(`{"a":1}`)
	sig := Sign("s3cret", t0, body)
	ts := "1796723200"
	if err := VerifySignature("s3cret", Sign("s3cret", time.Unix(1796723200, 0), body), ts, body, time.Unix(1796723200, 0).Add(time.Minute), DefaultReplayWindow); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(sig, "sha256=") {
		t.Fatal(sig)
	}
	now := time.Unix(1796723200, 0)
	good := Sign("s3cret", now, body)
	for name, tc := range map[string]struct {
		secret, sig, ts string
		body            []byte
		now             time.Time
	}{
		"wrong secret": {"other", good, ts, body, now},
		"tampered":     {"s3cret", good, ts, []byte(`{"a":2}`), now},
		"replayed":     {"s3cret", good, ts, body, now.Add(time.Hour)},
		"swapped ts":   {"s3cret", good, "1796723201", body, now},
		"bad ts":       {"s3cret", good, "x", body, now},
	} {
		if err := VerifySignature(tc.secret, tc.sig, tc.ts, tc.body, tc.now, DefaultReplayWindow); !errors.Is(err, ErrBadSignature) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestRouting(t *testing.T) {
	n, q := newNotifier(t,
		SinkConfig{Name: "all", Type: SinkSlack, URL: "https://a"},
		SinkConfig{Name: "decisions", Type: SinkWebhook, URL: "https://b", Secret: "s", Events: []core.NotificationKind{core.NotifyDecided}},
	)
	fire := events(t)
	count := func(name string) int {
		q.jobs = nil
		if err := fire[name](n); err != nil {
			t.Fatal(err)
		}
		return len(q.jobs)
	}
	if got := count("request_created"); got != 1 {
		t.Errorf("request_created -> %d sinks, want 1", got)
	}
	if got := count("decided_approved"); got != 2 {
		t.Errorf("decided -> %d sinks, want 2", got)
	}
	if got := count("digest_mismatch"); got != 2 {
		t.Errorf("critical must reach all sinks, got %d", got)
	}
	if got := count("signing_key_changed"); got != 2 {
		t.Errorf("critical must reach all sinks, got %d", got)
	}
	if got := count("scan_failed"); got != 1 {
		t.Errorf("scan_failed -> %d sinks, want 1", got)
	}
	if q.opts[0].UniqueKey == "" {
		t.Error("jobs need a unique key")
	}
}

func TestNewValidates(t *testing.T) {
	for name, s := range map[string]SinkConfig{
		"type":   {Name: "a", Type: "irc", URL: "u"},
		"url":    {Name: "a", Type: SinkSlack},
		"secret": {Name: "a", Type: SinkWebhook, URL: "u"},
		"name":   {Type: SinkSlack, URL: "u"},
	} {
		if _, err := New(Config{Sinks: []SinkConfig{s}}); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func jobFor(t *testing.T, n *Notifier, q *fakeQueue) core.Job {
	t.Helper()
	if err := n.OnRequestCreated(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	return q.jobs[len(q.jobs)-1]
}

func TestWebhookDelivery(t *testing.T) {
	var got struct {
		body []byte
		hdr  http.Header
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.body = readAll(r)
		got.hdr = r.Header.Clone()
	}))
	defer srv.Close()
	sink := SinkConfig{Name: "w", Type: SinkWebhook, URL: srv.URL, Secret: "s3cret"}
	n, q := newNotifier(t, sink)
	d, err := NewDeliverer([]SinkConfig{sink}, DelivererOptions{Now: func() time.Time { return t0 }})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Handle(context.Background(), jobFor(t, n, q)); err != nil {
		t.Fatal(err)
	}
	if err := VerifySignature("s3cret", got.hdr.Get(HeaderSignature), got.hdr.Get(HeaderTimestamp), got.body, t0, DefaultReplayWindow); err != nil {
		t.Fatal(err)
	}
	var ev Event
	if err := json.Unmarshal(got.body, &ev); err != nil || ev.Schema != SchemaV1 || ev.Kind != core.NotifyRequestCreated {
		t.Fatalf("payload = %s (%v)", got.body, err)
	}
}

func readAll(r *http.Request) []byte {
	var b bytes.Buffer
	_, _ = b.ReadFrom(r.Body)
	return b.Bytes()
}

func TestSlackDelivery(t *testing.T) {
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body = readAll(r)
		if r.Header.Get(HeaderSignature) != "" {
			t.Error("slack must not get a signature")
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	sink := SinkConfig{Name: "slack", Type: SinkSlack, URL: srv.URL}
	n, q := newNotifier(t, sink)
	d, _ := NewDeliverer([]SinkConfig{sink}, DelivererOptions{})
	if err := d.Handle(context.Background(), jobFor(t, n, q)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), `"blocks"`) {
		t.Fatalf("body = %s", body)
	}
}

func TestRetryOn500ThenSuccess(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()
	sink := SinkConfig{Name: "w", Type: SinkWebhook, URL: srv.URL, Secret: "s"}
	n, q := newNotifier(t, sink)
	d, _ := NewDeliverer([]SinkConfig{sink}, DelivererOptions{})
	j := jobFor(t, n, q)
	err := d.Handle(context.Background(), j)
	var cancel *river.JobCancelError
	if err == nil || errors.As(err, &cancel) {
		t.Fatalf("500 must be retryable, got %v", err)
	}
	if err := d.Handle(context.Background(), j); err != nil {
		t.Fatalf("second attempt: %v", err)
	}
	if calls.Load() != 2 {
		t.Fatalf("calls = %d", calls.Load())
	}
}

func TestPermanentFailuresCancel(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) }))
	defer srv.Close()
	sink := SinkConfig{Name: "w", Type: SinkWebhook, URL: srv.URL, Secret: "s"}
	n, q := newNotifier(t, sink)
	j := jobFor(t, n, q)
	d, _ := NewDeliverer([]SinkConfig{sink}, DelivererOptions{})
	var cancel *river.JobCancelError
	if err := d.Handle(context.Background(), j); !errors.As(err, &cancel) {
		t.Errorf("404 should cancel, got %v", err)
	}
	d2, _ := NewDeliverer(nil, DelivererOptions{})
	if err := d2.Handle(context.Background(), j); !errors.As(err, &cancel) {
		t.Errorf("unknown sink should cancel, got %v", err)
	}
}

func TestNoSecretsInLogs(t *testing.T) {
	const secret = "hunter2-signing-secret"
	const path = "/services/T000/B000/slackSecretToken"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }))
	url := srv.URL + path
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	sinks := []SinkConfig{
		{Name: "w", Type: SinkWebhook, URL: url, Secret: secret},
		{Name: "s", Type: SinkSlack, URL: url},
	}
	n, q := newNotifier(t, sinks...)
	d, _ := NewDeliverer(sinks, DelivererOptions{Logger: log})
	jobFor(t, n, q)
	for _, j := range q.jobs {
		_ = d.Handle(context.Background(), j)
	}
	srv.Close()
	for _, j := range q.jobs {
		_ = d.Handle(context.Background(), j)
	}
	if logs.Len() == 0 {
		t.Fatal("expected log output")
	}
	for _, s := range []string{secret, path, "slackSecretToken", srv.URL} {
		if strings.Contains(logs.String(), s) {
			t.Errorf("log leaks %q:\n%s", s, logs.String())
		}
	}
	for _, j := range q.jobs {
		if strings.Contains(j.Notification.Body, secret) || strings.Contains(j.Notification.Body, "slackSecretToken") {
			t.Error("job body leaks sink config")
		}
	}
}
