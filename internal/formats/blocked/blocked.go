// Package blocked holds what every format adapter shares for refused (or shadow-served) versions.
package blocked

import (
	"context"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/auth"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

// Mode is a per-feed adapter option: enforce refuses unapproved versions, shadow serves and records them.
type Mode string

const (
	Enforce Mode = "enforce"
	Shadow  Mode = "shadow"
)

func ParseMode(s string) (Mode, error) {
	switch m := Mode(s); m {
	case "", Enforce:
		return Enforce, nil
	case Shadow:
		return Shadow, nil
	}
	return "", fmt.Errorf("%w: mode %q (want enforce or shadow)", core.ErrInvalid, s)
}

// IsShadow treats the zero Mode as Enforce.
func (m Mode) IsShadow() bool { return m == Shadow }

// RequestURL is the UI link for requesting k in feed.
func RequestURL(base, feed string, k core.VersionKey) string {
	q := url.Values{"format": {string(k.Ref.Format)}, "package": {k.Ref.Name}, "feed": {feed}}
	if k.Version != "" {
		q.Set("version", k.Version)
	}
	return strings.TrimRight(base, "/") + "/requests/new?" + q.Encode()
}

// Log records a refused request (or, with wouldBlock, a shadow-served one); failures are only logged.
func Log(ctx context.Context, cat core.Catalog, log *slog.Logger, now time.Time, feed string, k core.VersionKey, wouldBlock bool) {
	if k.Ref.Name == "" || cat == nil {
		return
	}
	rec := core.BlockedRecord{At: now, Feed: feed, Ref: k.Ref, Version: k.Version, WouldBlock: wouldBlock}
	if p, ok := auth.PrincipalFrom(ctx); ok {
		rec.Client = p.Subject
	}
	if pi, ok := auth.PipelineFrom(ctx); ok {
		rec.CIProject, rec.CIPipeline = pi.ProjectPath, pi.PipelineID
	}
	if err := cat.LogBlocked(ctx, rec); err != nil {
		if log == nil {
			log = slog.Default()
		}
		log.WarnContext(ctx, "log blocked", "package", k.Ref.Name, "err", err)
	}
}

// Denied reports versions that shadow mode must still refuse: reviewers rejected or revoked them.
func Denied(s core.VersionState) bool {
	return s == core.StateRejected || s == core.StateRevoked
}
