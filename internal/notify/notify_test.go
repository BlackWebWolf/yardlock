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

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/terraform/upstream"
	"github.com/BlackWebWolf/yardlock/internal/monitor"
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
			return n.OnDecision(ctx, core.DecisionEvent{Version: ver, Request: &req, Decision: core.Decision{
				ID: 9, Kind: core.DecisionApprove, Decider: bob, Feeds: []string{"staging"}, Reason: "looks fine", ExpiresAt: ver.ExpiresAt,
			}})
		},
		"decided_rejected": func(n *Notifier) error {
			return n.OnDecision(ctx, core.DecisionEvent{Version: ver, Request: &req, Decision: core.Decision{
				ID: 10, Kind: core.DecisionReject, Decider: bob, Feeds: []string{"staging"}, Reason: "install script",
			}})
		},
		"decided_promoted": func(n *Notifier) error {
			return n.OnDecision(ctx, core.DecisionEvent{Version: ver, Decision: core.Decision{
				ID: 11, Kind: core.DecisionPromotion, Decider: bob, Feeds: []string{"prod"}, SourceFeed: "staging",
			}})
		},
		"decided_by_policy": func(n *Notifier) error {
			return n.OnDecision(ctx, core.DecisionEvent{Version: ver, Request: &req, Decision: core.Decision{
				ID: 12, Kind: core.DecisionApprove, Decider: core.SystemPrincipal, Feeds: []string{"staging"},
				Reason: "policy auto-approve: checked: integrity=pass, osv=pass",
			}})
		},
		"needs_review": func(n *Notifier) error {
			return n.Notify(ctx, core.Notification{Kind: core.NotifyNeedsReview, RequestID: 42, VersionID: 7,
				Subject: "Review needed: npm:lodash@4.17.21", Body: "osv: GHSA-xxxx high"})
		},
		"request_completed": func(n *Notifier) error {
			n.decs = func(_ context.Context, v core.ID) ([]core.Decision, error) {
				return map[core.ID][]core.Decision{
					7: {{RequestItemID: 1, Kind: core.DecisionApprove, Decider: core.SystemPrincipal, Reason: "policy auto-approve: checked: integrity=pass", DecidedAt: t0}},
					8: {{RequestItemID: 2, Kind: core.DecisionReject, Decider: bob, Reason: "install script <curl | sh>", DecidedAt: t0}},
				}[v], nil
			}
			r := req
			r.Status = core.RequestDecided
			r.Items = []core.RequestItem{
				{ID: 1, VersionID: 7, Key: core.VersionKey{Ref: pkgRef, Version: "4.17.21"}, Status: core.ItemApproved},
				{ID: 2, VersionID: 8, Key: core.VersionKey{Ref: core.PackageRef{Format: core.FormatNPM, Name: "left-pad"}, Version: "1.3.0"}, Status: core.ItemRejected},
				{ID: 3, VersionID: 9, Key: core.VersionKey{Ref: core.PackageRef{Format: core.FormatRaw, Name: "jqlang/jq"}, Version: "1.7.1"}, Status: core.ItemRejected,
					Outcome: &core.Outcome{Kind: core.OutcomeReject, Reasons: []string{"publisher checksum mismatch"}}},
			}
			return n.OnRequestCompleted(ctx, r)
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
		"version_vulnerable": func(n *Notifier) error {
			due := t0.Add(72 * time.Hour)
			return n.VersionVulnerable(ctx, monitor.Alert{Version: ver, RevokeDueAt: &due,
				Feed: core.Feed{Name: "prod", ApproverGroups: []string{"prod-approvers"},
					Monitor: core.FeedMonitor{NotifyAt: core.SeverityHigh, RevokeAt: core.SeverityCritical, RevokeAfter: 72 * time.Hour}},
				Findings: []core.MonitorFinding{{ID: "GHSA-aaaa", Severity: core.SeverityCritical}, {ID: "CVE-2026-1", Severity: core.SeverityHigh}},
			}, []string{"group/app", "group/api"})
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

func TestRequestCompletedTitlesAndID(t *testing.T) {
	ctx := context.Background()
	mk := func(st ...core.ItemStatus) core.Request {
		r := core.Request{ID: 5, Requester: alice, Status: core.RequestDecided}
		for i, s := range st {
			r.Items = append(r.Items, core.RequestItem{ID: core.ID(i + 1), VersionID: core.ID(i + 1), Key: core.VersionKey{Ref: pkgRef, Version: "1"}, Status: s})
		}
		return r
	}
	for want, r := range map[string]core.Request{
		"Request #5 approved":                                mk(core.ItemApproved, core.ItemApproved),
		"Request #5 rejected":                                mk(core.ItemRejected),
		"Request #5 partly approved: 1 approved, 2 rejected": mk(core.ItemApproved, core.ItemRejected, core.ItemRejected),
	} {
		n, q := newNotifier(t, SinkConfig{Name: "s", Type: SinkWebhook, URL: "https://x", Secret: "k"})
		if err := n.OnRequestCompleted(ctx, r); err != nil {
			t.Fatal(err)
		}
		if err := n.OnRequestCompleted(ctx, r); err != nil {
			t.Fatal(err)
		}
		var env envelope
		if err := json.Unmarshal([]byte(q.jobs[0].Notification.Body), &env); err != nil {
			t.Fatal(err)
		}
		if env.Event.Title != want {
			t.Errorf("title %q, want %q", env.Event.Title, want)
		}
		if q.opts[0].UniqueKey != q.opts[1].UniqueKey {
			t.Errorf("repeated completion has a new unique key: %s vs %s", q.opts[0].UniqueKey, q.opts[1].UniqueKey)
		}
	}
}

func TestSlackItemsCapped(t *testing.T) {
	var items []EventItem
	for range 40 {
		items = append(items, EventItem{Package: "npm:x", Version: "1.0.0", Status: "approved", DecidedBy: "policy", Reason: strings.Repeat("r", 500)})
	}
	got := slackItems(items)
	if n := len([]rune(got)); n > 3000 || !strings.Contains(got, "and 25 more") {
		t.Fatalf("len %d:\n%s", n, got)
	}
}

func TestDeciderNames(t *testing.T) {
	for _, c := range []struct {
		p    core.Principal
		want string
	}{
		{core.SystemPrincipal, "policy"},
		{core.Principal{Subject: "system:pipeline"}, "pipeline"},
		{core.Principal{Subject: "oidc:carol@example.com"}, "oidc:carol@example.com"},
	} {
		if got := deciderName(c.p); got != c.want {
			t.Errorf("%+v: %q, want %q", c.p, got, c.want)
		}
	}
}

func TestNeedsReviewRepeatSharesUniqueKey(t *testing.T) {
	n, q := newNotifier(t, SinkConfig{Name: "s", Type: SinkSlack, URL: "https://x"})
	c := core.Notification{Kind: core.NotifyNeedsReview, RequestID: 2, VersionID: 7, Subject: "Review needed", Body: "osv high"}
	for range 2 {
		n.now = func() time.Time { return time.Now() }
		if err := n.Notify(context.Background(), c); err != nil {
			t.Fatal(err)
		}
	}
	if q.opts[0].UniqueKey != q.opts[1].UniqueKey {
		t.Fatalf("keys differ: %s %s", q.opts[0].UniqueKey, q.opts[1].UniqueKey)
	}
}
