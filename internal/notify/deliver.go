package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/riverqueue/river"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

const deliverTimeout = 10 * time.Second

// Deliverer is the JobNotify handler: it sends one event to one sink per attempt.
// River retries any returned error with its exponential backoff.
type Deliverer struct {
	sinks map[string]SinkConfig
	http  *http.Client
	log   *slog.Logger
	now   func() time.Time
}

type DelivererOptions struct {
	HTTP   *http.Client
	Logger *slog.Logger
	Now    func() time.Time
}

func NewDeliverer(sinks []SinkConfig, o DelivererOptions) (*Deliverer, error) {
	if err := validateSinks(sinks); err != nil {
		return nil, err
	}
	d := &Deliverer{sinks: map[string]SinkConfig{}, http: o.HTTP, log: o.Logger, now: o.Now}
	for _, s := range sinks {
		d.sinks[s.Name] = s
	}
	if d.http == nil {
		d.http = &http.Client{Timeout: deliverTimeout}
	}
	if d.log == nil {
		d.log = slog.Default()
	}
	if d.now == nil {
		d.now = time.Now
	}
	return d, nil
}

// Handle matches queue.Handler. Permanent failures (unknown sink, 4xx other than 408/429) cancel the job.
func (d *Deliverer) Handle(ctx context.Context, j core.Job) error {
	if j.Notification == nil {
		return river.JobCancel(errors.New("notify: job without notification"))
	}
	var env envelope
	if err := json.Unmarshal([]byte(j.Notification.Body), &env); err != nil {
		return river.JobCancel(fmt.Errorf("notify: bad envelope: %w", err))
	}
	s, ok := d.sinks[env.Sink]
	if !ok {
		return river.JobCancel(fmt.Errorf("notify: sink %q is not configured", env.Sink))
	}
	err := d.send(ctx, s, env.Event)
	if err == nil {
		d.log.InfoContext(ctx, "notification delivered", "sink", s.Name, "kind", env.Event.Kind, "event", env.Event.ID)
		return nil
	}
	d.log.WarnContext(ctx, "notification delivery failed", "sink", s.Name, "kind", env.Event.Kind, "event", env.Event.ID, "err", err)
	var se *statusError
	if errors.As(err, &se) && se.permanent() {
		return river.JobCancel(err)
	}
	return err
}

type statusError struct{ code int }

func (e *statusError) Error() string { return "receiver returned HTTP " + strconv.Itoa(e.code) }

func (e *statusError) permanent() bool {
	return e.code >= 400 && e.code < 500 && e.code != http.StatusRequestTimeout && e.code != http.StatusTooManyRequests
}

func (d *Deliverer) send(ctx context.Context, s SinkConfig, e Event) error {
	var (
		body []byte
		err  error
	)
	if s.Type == SinkSlack {
		body, err = slackPayload(e)
	} else {
		body, err = webhookBody(e)
	}
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.URL, bytes.NewReader(body))
	if err != nil {
		return errors.New("invalid sink url")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "yardlock-notify")
	if s.Type == SinkWebhook {
		ts := d.now()
		req.Header.Set(HeaderTimestamp, strconv.FormatInt(ts.Unix(), 10))
		req.Header.Set(HeaderSignature, Sign(s.Secret, ts, body))
	}
	resp, err := d.http.Do(req)
	if err != nil {
		// *url.Error embeds the request URL, which for Slack is the secret.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("send: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return &statusError{code: resp.StatusCode}
	}
	return nil
}
