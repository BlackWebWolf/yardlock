package api

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// MonitorSource backs the approved-version monitor views and accepting a finding; *catalog.Catalog implements it.
type MonitorSource interface {
	VersionMonitor(ctx context.Context, versionID core.ID) ([]core.MonitorFinding, []core.AcceptedFinding, error)
	AcceptFinding(ctx context.Context, a core.AcceptedFinding) (core.AcceptedFinding, error)
}

func monitorFindingView(m core.MonitorFinding) map[string]any {
	return map[string]any{"feed": m.Feed, "id": m.ID, "severity": m.Severity.String(), "title": m.Title,
		"first_seen_at": m.FirstSeenAt.UTC(), "notified_at": utcOrNil(m.NotifiedAt), "revoke_due_at": utcOrNil(m.RevokeDueAt),
		"would_revoke_at": utcOrNil(m.WouldRevokeAt), "revoked_at": utcOrNil(m.RevokedAt), "accepted": m.Accepted, "pending": m.Pending}
}

func acceptedView(a core.AcceptedFinding) map[string]any {
	return map[string]any{"feed": a.Feed, "finding": a.FindingID, "reason": a.Reason, "accepted_by": a.AcceptedBy,
		"accepted_at": a.AcceptedAt.UTC()}
}

func utcOrNil(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.UTC()
}

// pendingRevocations groups the still-due findings per feed with the earliest deadline.
func pendingRevocations(ms []core.MonitorFinding) map[string]map[string]any {
	out := map[string]map[string]any{}
	for _, m := range ms {
		if !m.Pending || m.RevokeDueAt == nil {
			continue
		}
		p, ok := out[m.Feed]
		if !ok {
			p = map[string]any{"feed": m.Feed, "deadline": m.RevokeDueAt.UTC(), "findings": []string{}}
			out[m.Feed] = p
		}
		if d := m.RevokeDueAt.UTC(); d.Before(p["deadline"].(time.Time)) {
			p["deadline"] = d
		}
		p["findings"] = append(p["findings"].([]string), m.ID)
	}
	return out
}

func (a *API) versionMonitor(w http.ResponseWriter, r *http.Request) {
	if _, err := principal(r); err != nil {
		a.fail(w, r, err)
		return
	}
	id, err := pathID(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if _, err := a.cat.GetVersionByID(r.Context(), id); err != nil {
		a.fail(w, r, err)
		return
	}
	out := map[string]any{"findings": []any{}, "pending_revocations": []any{}, "accepted": []any{}}
	if a.monitor == nil {
		writeJSON(w, http.StatusOK, out)
		return
	}
	ms, acc, err := a.monitor.VersionMonitor(r.Context(), id)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	findings := make([]any, len(ms))
	for i, m := range ms {
		findings[i] = monitorFindingView(m)
	}
	pend := pendingRevocations(ms)
	pending := make([]any, 0, len(pend))
	for _, m := range ms {
		if p, ok := pend[m.Feed]; ok {
			pending = append(pending, p)
			delete(pend, m.Feed)
		}
	}
	accepted := make([]any, len(acc))
	for i, x := range acc {
		accepted[i] = acceptedView(x)
	}
	out["findings"], out["pending_revocations"], out["accepted"] = findings, pending, accepted
	writeJSON(w, http.StatusOK, out)
}

// acceptFinding lets an approver of the feed accept one finding of a version there: the monitor stops notifying
// and revoking for it, and a pending revocation for it is cancelled.
func (a *API) acceptFinding(w http.ResponseWriter, r *http.Request) {
	p, err := principal(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	id, err := pathID(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if p.Kind == core.PrincipalPipeline {
		a.fail(w, r, forbidden("pipelines cannot accept findings"))
		return
	}
	var b struct {
		Feed    string `json:"feed"`
		Finding string `json:"finding"`
		Reason  string `json:"reason"`
	}
	if err := decodeBody(w, r, &b); err != nil {
		a.fail(w, r, err)
		return
	}
	b.Finding, b.Reason = strings.TrimSpace(b.Finding), strings.TrimSpace(b.Reason)
	if b.Feed == "" || b.Finding == "" || len(b.Finding) > 200 || b.Reason == "" || len([]rune(b.Reason)) > 4000 {
		a.fail(w, r, badRequest("feed, finding (at most 200 characters) and reason (at most 4000) are required"))
		return
	}
	if a.monitor == nil {
		a.fail(w, r, &apiError{http.StatusNotImplemented, "not_implemented", "the catalog does not record accepted findings"})
		return
	}
	f, err := a.cat.GetFeed(r.Context(), b.Feed)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if err := requireApprover(p, []core.Feed{f}); err != nil {
		a.fail(w, r, err)
		return
	}
	acc, err := a.monitor.AcceptFinding(r.Context(), core.AcceptedFinding{VersionID: id, Feed: f.Name, FindingID: b.Finding,
		Reason: b.Reason, AcceptedBy: p.Subject, AcceptedAt: a.now().UTC()})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, acceptedView(acc))
}

// preflightMonitor adds pending_revocation and accepted_findings to each preflight feed entry.
func (a *API) preflightMonitor(ctx context.Context, versionID core.ID, items []map[string]any) error {
	if a.monitor == nil {
		return nil
	}
	ms, acc, err := a.monitor.VersionMonitor(ctx, versionID)
	if err != nil {
		return err
	}
	pend := pendingRevocations(ms)
	for _, it := range items {
		feed, _ := it["feed"].(string)
		it["pending_revocation"] = nil
		if p, ok := pend[feed]; ok {
			it["pending_revocation"] = map[string]any{"deadline": p["deadline"], "findings": p["findings"]}
		}
		ids := []string{}
		for _, x := range acc {
			if x.Feed == feed {
				ids = append(ids, x.FindingID)
			}
		}
		it["accepted_findings"] = ids
	}
	return nil
}
