package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/api"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/terraform/upstream"
	"github.com/BlackWebWolf/yardlock/internal/pinning"
)

var (
	_ api.Hooks       = (*Notifier)(nil)
	_ pinning.Alerter = (*Notifier)(nil)
	_ core.Notifier   = (*Notifier)(nil)
)

var (
	ErrUnknownSinkType = errors.New("notify: unknown sink type")
	ErrInvalidSink     = errors.New("notify: invalid sink config")
)

type SinkType string

const (
	SinkSlack   SinkType = "slack"
	SinkWebhook SinkType = "webhook"
)

// SinkConfig describes one destination. Events routes kinds to it; empty means every kind.
// Critical events reach every sink regardless of Events.
type SinkConfig struct {
	Name   string
	Type   SinkType
	URL    string
	Secret string // webhook HMAC key
	Events []core.NotificationKind
}

func (s SinkConfig) accepts(e Event) bool {
	return e.Critical() || len(s.Events) == 0 || slices.Contains(s.Events, e.Kind)
}

func validateSinks(sinks []SinkConfig) error {
	seen := map[string]bool{}
	for _, s := range sinks {
		if s.Type != SinkSlack && s.Type != SinkWebhook {
			return fmt.Errorf("%w: %q", ErrUnknownSinkType, s.Type)
		}
		switch {
		case s.Name == "" || seen[s.Name]:
			return fmt.Errorf("%w: empty or duplicate name", ErrInvalidSink)
		case s.URL == "":
			return fmt.Errorf("%w: sink %q has no url", ErrInvalidSink, s.Name)
		case s.Type == SinkWebhook && s.Secret == "":
			return fmt.Errorf("%w: webhook sink %q has no secret", ErrInvalidSink, s.Name)
		}
		seen[s.Name] = true
	}
	return nil
}

type Config struct {
	Queue core.Queue
	Sinks []SinkConfig
	// BaseURL is the UI origin used for links, e.g. https://yardlock.example.com.
	BaseURL string
	Now     func() time.Time
}

// envelope is the durable job body: one event for one sink. It holds no URL or secret.
type envelope struct {
	Sink  string `json:"sink"`
	Event Event  `json:"event"`
}

type Notifier struct {
	q     core.Queue
	sinks []SinkConfig
	base  string
	now   func() time.Time
}

func New(c Config) (*Notifier, error) {
	if err := validateSinks(c.Sinks); err != nil {
		return nil, err
	}
	n := &Notifier{q: c.Queue, sinks: c.Sinks, base: strings.TrimRight(c.BaseURL, "/"), now: c.Now}
	if n.now == nil {
		n.now = time.Now
	}
	return n, nil
}

func (n *Notifier) link(path string, id core.ID) string {
	if n.base == "" || id == 0 {
		return ""
	}
	return n.base + path + strconv.FormatInt(int64(id), 10)
}

func (n *Notifier) newEvent(kind core.NotificationKind, sev, title, subject, extra string) Event {
	at := n.now().UTC()
	return Event{Schema: SchemaV1, ID: eventID(kind, subject, at, extra), Kind: kind, Severity: sev, OccurredAt: at, Title: title}
}

// Publish enqueues one job per matching sink. A failure on one sink does not stop the others.
func (n *Notifier) Publish(ctx context.Context, e Event) error {
	var errs []error
	for _, s := range n.sinks {
		if !s.accepts(e) {
			continue
		}
		body, err := json.Marshal(envelope{Sink: s.Name, Event: e})
		if err != nil {
			errs = append(errs, err)
			continue
		}
		job := core.Job{
			Kind:      core.JobNotify,
			VersionID: e.VersionID,
			Notification: &core.Notification{
				Kind: e.Kind, Subject: e.Title, Body: string(body), URL: e.URL,
				RequestID: e.RequestID, VersionID: e.VersionID,
			},
		}
		if err := n.q.Enqueue(ctx, job, core.EnqueueOpts{UniqueKey: e.ID + ":" + s.Name}); err != nil {
			errs = append(errs, fmt.Errorf("enqueue %s for sink %s: %w", e.Kind, s.Name, err))
		}
	}
	return errors.Join(errs...)
}

// Notify implements core.Notifier for callers that already hold a core.Notification.
func (n *Notifier) Notify(ctx context.Context, c core.Notification) error {
	e := n.newEvent(c.Kind, SeverityInfo, c.Subject, c.Subject, c.Body)
	if c.Kind == core.NotifyDigestMismatch {
		e.Severity = SeverityCritical
	}
	e.RequestID, e.VersionID, e.URL, e.Reason = c.RequestID, c.VersionID, c.URL, c.Body
	return n.Publish(ctx, e)
}

func (n *Notifier) OnRequestCreated(ctx context.Context, r core.Request) error {
	e := n.newEvent(core.NotifyRequestCreated, SeverityInfo, "Approval requested", "request:"+strconv.FormatInt(int64(r.ID), 10), "")
	e.Feeds, e.Requester, e.Reason, e.RequestID = r.Feeds, r.Requester.Subject, r.Reason, r.ID
	e.URL = n.link("/requests/", r.ID)
	switch len(r.Items) {
	case 0:
	case 1:
		e.Package, e.Version, e.VersionID = r.Items[0].Key.Ref.String(), r.Items[0].Key.Version, r.Items[0].VersionID
	default:
		keys := make([]string, 0, len(r.Items))
		for _, it := range r.Items {
			keys = append(keys, it.Key.String())
		}
		e.Details = map[string]string{"items": strings.Join(keys, ", ")}
	}
	return n.Publish(ctx, e)
}

func (n *Notifier) OnDecision(ctx context.Context, d core.DecisionEvent) error {
	kind, title := core.NotifyDecided, "Decision recorded"
	switch d.Decision.Kind {
	case core.DecisionApprove:
		title = "Version approved"
	case core.DecisionReject:
		title = "Version rejected"
	case core.DecisionPromotion:
		title = "Version promoted"
	case core.DecisionRevoke:
		kind, title = core.NotifyRevoked, "Version revoked"
	}
	pkg := d.Version.Ref.String()
	e := n.newEvent(kind, SeverityInfo, title, "version:"+pkg+"@"+d.Version.Name, strconv.FormatInt(int64(d.Decision.ID), 10))
	e.Package, e.Version, e.VersionID = pkg, d.Version.Name, d.Version.ID
	e.Feeds, e.Decider, e.Decision, e.Reason = d.Decision.Feeds, d.Decision.Decider.Subject, string(d.Decision.Kind), d.Decision.Reason
	e.ExpiresAt = d.Decision.ExpiresAt
	if d.Decision.SourceFeed != "" {
		e.Details = map[string]string{"source_feed": d.Decision.SourceFeed}
	}
	if d.Request != nil {
		e.Requester, e.RequestID = d.Request.Requester.Subject, d.Request.ID
		e.URL = n.link("/requests/", d.Request.ID)
	} else {
		e.URL = n.link("/versions/", d.Version.ID)
	}
	return n.Publish(ctx, e)
}

// Alert implements pinning.Alerter.
func (n *Notifier) Alert(ctx context.Context, m pinning.Mismatch) error {
	e := n.newEvent(core.NotifyDigestMismatch, SeverityCritical, "Digest mismatch: upstream bytes changed", m.Subject, m.Path+string(m.Actual))
	e.Package, e.VersionID = m.Subject, m.VersionID
	e.Details = map[string]string{
		"format": string(m.Format), "path": m.Path, "expected_digest": string(m.Expected), "actual_digest": string(m.Actual),
	}
	e.URL = n.link("/versions/", m.VersionID)
	return n.Publish(ctx, e)
}

// SigningKeyChanged reports a Terraform namespace whose verified signer differs from the recorded key.
func (n *Notifier) SigningKeyChanged(ctx context.Context, err *upstream.ErrSigningKeyChanged) error {
	e := n.newEvent(KindSigningKeyChanged, SeverityCritical, "Upstream signing key changed", "namespace:"+err.Namespace, strings.Join(err.New, ","))
	e.Package = err.Namespace
	e.Details = map[string]string{
		"namespace": err.Namespace, "recorded_keys": strings.Join(err.Old, ","), "current_keys": strings.Join(err.New, ","),
	}
	return n.Publish(ctx, e)
}

// ScanFailed reports a scan whose verdict is error or fail.
func (n *Notifier) ScanFailed(ctx context.Context, v core.Version, sv core.ScanVerdict) error {
	pkg := v.Ref.String()
	e := n.newEvent(KindScanFailed, SeverityWarning, "Scan failed", "version:"+pkg+"@"+v.Name, sv.Scanner)
	e.Package, e.Version, e.VersionID = pkg, v.Name, v.ID
	e.Reason = sv.Summary
	e.Details = map[string]string{"scanner": sv.Scanner, "status": string(sv.Status)}
	e.URL = n.link("/versions/", v.ID)
	return n.Publish(ctx, e)
}

// ExpiringWindow is how far ahead VersionExpiring is meant to be called.
const ExpiringWindow = 14 * 24 * time.Hour

// VersionExpiring reports an approved version that expires within ExpiringWindow.
func (n *Notifier) VersionExpiring(ctx context.Context, v core.Version) error {
	if v.ExpiresAt == nil {
		return nil
	}
	exp := v.ExpiresAt.UTC()
	pkg := v.Ref.String()
	e := n.newEvent(KindVersionExpiring, SeverityInfo, "Approval expiring soon", "version:"+pkg+"@"+v.Name, exp.Format(time.RFC3339))
	e.Package, e.Version, e.VersionID = pkg, v.Name, v.ID
	e.ExpiresAt = &exp
	e.URL = n.link("/versions/", v.ID)
	return n.Publish(ctx, e)
}
