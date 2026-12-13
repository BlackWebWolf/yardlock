package scan

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/riverqueue/river"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/queue"
	"github.com/BlackWebWolf/yardlock/internal/telemetry"
)

const DefaultTimeout = 5 * time.Minute

// VerdictSink persists signed verdicts; core.Catalog satisfies it.
type VerdictSink interface {
	SaveScan(ctx context.Context, versionID core.ID, v core.ScanVerdict) error
}

// VersionSource is the read-only slice of core.Catalog the worker needs.
type VersionSource interface {
	GetVersionByID(ctx context.Context, id core.ID) (core.Version, error)
	ListFiles(ctx context.Context, versionID core.ID) ([]core.VersionFile, error)
}

type Runner struct {
	Source   VersionSource
	Blobs    core.BlobStore
	Sink     VerdictSink
	Key      ed25519.PrivateKey
	Scanners []core.Scanner
	Timeout  time.Duration
	Log      *slog.Logger
	// Metrics, when set, records scan and check durations.
	Metrics *Metrics
	now     func() time.Time
}

func (r *Runner) timeout() time.Duration {
	if r.Timeout > 0 {
		return r.Timeout
	}
	return DefaultTimeout
}

func (r *Runner) clock() time.Time {
	if r.now != nil {
		return r.now()
	}
	return time.Now()
}

// Register wires the runner as the handler of core.JobScan.
func (r *Runner) Register(w *river.Workers) error {
	return queue.Register(w, core.JobScan, r.Handle)
}

func (r *Runner) Handle(ctx context.Context, j core.Job) error {
	if j.Kind != core.JobScan {
		return fmt.Errorf("%w: job kind %q", core.ErrInvalid, j.Kind)
	}
	v, err := r.Source.GetVersionByID(ctx, j.VersionID)
	if err != nil {
		return err
	}
	if v.Digest == "" {
		return fmt.Errorf("%w: version %d has no pinned digest", core.ErrInvalid, v.ID)
	}
	files, err := r.Source.ListFiles(ctx, v.ID)
	if err != nil {
		return err
	}
	art := core.Artifact{Version: v, Files: files, Open: r.open}
	verdict := r.Run(ctx, art)
	if err := ctx.Err(); err != nil {
		return err
	}
	sv, err := SignVerdict(r.Key, v.ID, v.Digest, verdict, r.clock())
	if err != nil {
		return err
	}
	if err := r.Sink.SaveScan(ctx, v.ID, sv); err != nil {
		return err
	}
	r.Metrics.saved(ctx, v, files, verdict.Status)
	return nil
}

func (r *Runner) open(ctx context.Context, f core.VersionFile) (io.ReadCloser, error) {
	rc, _, err := r.Blobs.Get(ctx, core.ZoneQuarantine, f.Digest)
	return rc, err
}

// rank orders pass < warn (review) < error (not-pass) < fail (reject); unknown statuses count as error.
func rank(s core.VerdictStatus) int {
	switch s {
	case core.VerdictPass:
		return 0
	case core.VerdictWarn:
		return 1
	case core.VerdictFail:
		return 3
	}
	return 2
}

// Run executes every applicable scanner and combines the results, worst status wins.
func (r *Runner) Run(ctx context.Context, a core.Artifact) core.ScanVerdict {
	start := r.clock()
	out := core.ScanVerdict{Scanner: core.CombinedScanner, Status: core.VerdictPass, StartedAt: start}
	var parts []string
	for _, s := range r.Scanners {
		if !s.Applies(a.Version.Ref.Format) {
			continue
		}
		v := r.runOne(ctx, s, a)
		parts = append(parts, s.Name()+"="+string(v.Status))
		out.Findings = append(out.Findings, v.Findings...)
		if rank(v.Status) > rank(out.Status) {
			out.Status = v.Status
		}
	}
	if len(parts) == 0 {
		out.Summary = "no applicable scanners"
		out.Status = core.VerdictError
	} else {
		out.Summary = strings.Join(parts, ", ")
	}
	out.FinishedAt = r.clock()
	r.Metrics.scanned(ctx, a.Version.Ref.Format, out.Status, out.FinishedAt.Sub(start))
	return out
}

func (r *Runner) runOne(ctx context.Context, s core.Scanner, a core.Artifact) (out core.ScanVerdict) {
	ctx, span := otel.Tracer(telemetry.ScopeName).Start(ctx, "check "+s.Name(), trace.WithAttributes(
		attribute.String("check", s.Name()), attribute.String("format", string(a.Version.Ref.Format)), attribute.Int64("version.id", int64(a.Version.ID))))
	errType, started := "", r.clock()
	defer func() {
		r.Metrics.checked(ctx, s.Name(), a.Version.Ref.Format, out.Status, errType, r.clock().Sub(started))
		span.SetAttributes(attribute.String("status", string(out.Status)))
		if errType != "" {
			span.SetStatus(codes.Error, out.Summary)
		}
		span.End()
	}()
	cctx, cancel := context.WithTimeout(ctx, r.timeout())
	defer cancel()
	type res struct {
		v   core.ScanVerdict
		err error
	}
	ch := make(chan res, 1)
	go func() {
		defer func() {
			if p := recover(); p != nil {
				ch <- res{err: fmt.Errorf("panic: %v", p)}
			}
		}()
		v, err := s.Scan(cctx, a)
		ch <- res{v, err}
	}()
	fail := func(err error) core.ScanVerdict {
		if errType == "" {
			errType = "failure"
		}
		if r.Log != nil {
			r.Log.WarnContext(ctx, "scanner failed", "scanner", s.Name(), "version", a.Version.ID, "err", err)
		}
		return core.ScanVerdict{Scanner: s.Name(), Status: core.VerdictError, Summary: err.Error(), StartedAt: started, FinishedAt: r.clock()}
	}
	select {
	case x := <-ch:
		if x.err != nil {
			return fail(x.err)
		}
		x.v.Scanner = s.Name()
		switch x.v.Status {
		case core.VerdictPass, core.VerdictWarn, core.VerdictFail, core.VerdictError:
		default:
			x.v.Status = core.VerdictError
		}
		return x.v
	case <-cctx.Done():
		err := cctx.Err()
		if errors.Is(err, context.DeadlineExceeded) {
			errType = "timeout"
			err = fmt.Errorf("timeout after %s", r.timeout())
		}
		return fail(err)
	}
}
