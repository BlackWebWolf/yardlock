package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/formats/npm"
	"github.com/BlackWebWolf/yardlock/internal/formats/raw"
	"github.com/BlackWebWolf/yardlock/internal/formats/terraform/upstream"
	"github.com/BlackWebWolf/yardlock/internal/notify"
	"github.com/BlackWebWolf/yardlock/internal/pinning"
	"github.com/BlackWebWolf/yardlock/internal/pipeline"
	"github.com/BlackWebWolf/yardlock/internal/policy"
)

// verificationFailed is true for upstream errors that retrying cannot fix: signature, integrity and size violations.
func verificationFailed(err error) bool {
	var changed *upstream.ErrSigningKeyChanged
	return errors.As(err, &changed) ||
		errors.Is(err, upstream.ErrSignature) || errors.Is(err, upstream.ErrTooLarge) ||
		errors.Is(err, npm.ErrIntegrity) || errors.Is(err, npm.ErrSignature) || errors.Is(err, npm.ErrUnknownKey) ||
		errors.Is(err, raw.ErrSignature) || errors.Is(err, pinning.ErrTooLarge)
}

// pipelineNotifier raises fetch rejections as critical events and passes everything else through.
type pipelineNotifier struct {
	*notify.Notifier
	now func() time.Time
}

func (n pipelineNotifier) Notify(ctx context.Context, c core.Notification) error {
	if c.Kind != core.NotifyFetchRejected {
		return n.Notifier.Notify(ctx, c)
	}
	at := n.now().UTC()
	sum := sha256.Sum256([]byte(string(c.Kind) + c.Subject + at.Format(time.RFC3339Nano)))
	return n.Publish(ctx, notify.Event{
		Schema: notify.SchemaV1, ID: hex.EncodeToString(sum[:8]), Kind: c.Kind, Severity: notify.SeverityCritical,
		OccurredAt: at, Title: c.Subject, Reason: c.Body, RequestID: c.RequestID, VersionID: c.VersionID,
		URL: n.SubjectLink(c.RequestID, c.VersionID),
	})
}

func (d *Deps) newPipeline(pol *policy.Engine, a Adapters) (*pipeline.Pipeline, error) {
	trusted, err := trustedKeys(d.Config.ScanTrustedKeys)
	if err != nil {
		return nil, err
	}
	return pipeline.New(pipeline.Config{
		Store: d.Catalog, Adapters: a, Policy: pol, Queue: d.Queue, Notifier: pipelineNotifier{d.Notifier, d.Now},
		Hooks: multiHooks{d.Notifier, d.decisions}, Metrics: pipeline.NewMetrics(d.meter()),
		VerifyScan: verifier(trusted), Permanent: verificationFailed, Now: d.Now, Log: d.Log,
	}), nil
}
