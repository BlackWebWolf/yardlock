package api

import (
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

func timeParam(r *http.Request, name string) (time.Time, error) {
	s := r.URL.Query().Get(name)
	if s == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, badRequest(name + " must be an RFC 3339 date-time")
	}
	return t.UTC(), nil
}

func idParam(r *http.Request, name string) (core.ID, error) {
	n, err := seqParam(r, name)
	return core.ID(n), err
}

func auditEventView(e core.AuditEvent) map[string]any {
	data := e.Data
	if data == nil {
		data = map[string]any{}
	}
	return map[string]any{"seq": e.Seq, "at": e.At.UTC(), "actor": e.Actor, "action": e.Action, "subject": e.Subject,
		"data": data, "prev_hash": hex.EncodeToString(e.PrevHash), "hash": hex.EncodeToString(e.Hash)}
}

func (a *API) listAuditEvents(w http.ResponseWriter, r *http.Request) {
	if err := a.requireAuditGroup(r); err != nil {
		a.fail(w, r, err)
		return
	}
	page, err := parsePage(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	q := r.URL.Query()
	f := core.AuditFilter{Action: q.Get("type"), Actor: q.Get("actor"), Page: page}
	if f.VersionID, err = idParam(r, "version_id"); err == nil {
		f.RequestID, err = idParam(r, "request_id")
	}
	if err == nil {
		f.From, err = timeParam(r, "from")
	}
	if err == nil {
		f.To, err = timeParam(r, "to")
	}
	if err == nil && !f.From.IsZero() && !f.To.IsZero() && !f.From.Before(f.To) {
		err = badRequest("from must be before to")
	}
	if err != nil {
		a.fail(w, r, err)
		return
	}
	evs, next, err := a.cat.ListAuditEvents(r.Context(), f)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	items := make([]map[string]any, 0, len(evs))
	for _, e := range evs {
		items = append(items, auditEventView(e))
	}
	pageResponse(w, items, next)
}

func limitParam(r *http.Request) (int, error) {
	s := r.URL.Query().Get("limit")
	if s == "" {
		return defaultLimit, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > maxLimit {
		return 0, badRequest("limit must be 1 to 500")
	}
	return n, nil
}

// parseWithin accepts "<n>d" or a Go duration such as "36h".
func parseWithin(s string) (time.Duration, error) {
	if s == "" {
		return 14 * 24 * time.Hour, nil
	}
	var d time.Duration
	var err error
	if days, ok := strings.CutSuffix(s, "d"); ok {
		var n int
		n, err = strconv.Atoi(days)
		d = time.Duration(n) * 24 * time.Hour
	} else {
		d, err = time.ParseDuration(s)
	}
	if err != nil || d <= 0 || d > 3650*24*time.Hour {
		return 0, badRequest("within must be a positive duration such as 14d or 36h, at most 3650d")
	}
	return d, nil
}

func (a *API) expiringStats(w http.ResponseWriter, r *http.Request) {
	if _, err := principal(r); err != nil {
		a.fail(w, r, err)
		return
	}
	within, err := parseWithin(r.URL.Query().Get("within"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	limit, err := limitParam(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	ctx := r.Context()
	feed := r.URL.Query().Get("feed")
	if feed != "" {
		if _, err := a.cat.GetFeed(ctx, feed); err != nil {
			a.fail(w, r, err)
			return
		}
	}
	vs, err := a.cat.ExpiringVersions(ctx, feed, a.now().UTC().Add(within), limit)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	en := a.enricher(ctx)
	ids := make([]core.ID, len(vs))
	for i, v := range vs {
		ids[i] = v.ID
	}
	if err := en.preloadPulls(ids); err != nil {
		a.fail(w, r, err)
		return
	}
	items := make([]map[string]any, 0, len(vs))
	for _, v := range vs {
		m, err := en.version(v)
		if err != nil {
			a.fail(w, r, err)
			return
		}
		items = append(items, m)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (a *API) scanStats(w http.ResponseWriter, r *http.Request) {
	if _, err := principal(r); err != nil {
		a.fail(w, r, err)
		return
	}
	limit, err := limitParam(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	f := core.ScanFilter{Limit: limit}
	for _, s := range r.URL.Query()["status"] {
		for _, st := range strings.Split(s, ",") {
			switch v := core.VerdictStatus(st); v {
			case core.VerdictPass, core.VerdictWarn, core.VerdictFail, core.VerdictError:
				f.Statuses = append(f.Statuses, v)
			default:
				a.fail(w, r, badRequest("unknown scan status "+st))
				return
			}
		}
	}
	if f.Since, err = timeParam(r, "since"); err != nil {
		a.fail(w, r, err)
		return
	}
	scans, err := a.cat.RecentScans(r.Context(), f)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	items := make([]map[string]any, 0, len(scans))
	for _, s := range scans {
		items = append(items, map[string]any{"version_id": s.VersionID, "format": string(s.Key.Ref.Format),
			"package": s.Key.Ref.Name, "version": s.Key.Version, "scanner": s.Scanner, "status": string(s.Status),
			"summary": s.Summary, "findings": s.Findings, "max_severity": s.MaxSeverity.String(), "finished_at": s.FinishedAt.UTC()})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (a *API) blockedStats(w http.ResponseWriter, r *http.Request) {
	if _, err := principal(r); err != nil {
		a.fail(w, r, err)
		return
	}
	q := r.URL.Query()
	f := core.BlockedFilter{Feed: q.Get("feed")}
	var err error
	if f.Limit, err = limitParam(r); err != nil {
		a.fail(w, r, err)
		return
	}
	if f.Since, err = timeParam(r, "since"); err != nil {
		a.fail(w, r, err)
		return
	}
	if f.Feed != "" {
		if _, err := a.cat.GetFeed(r.Context(), f.Feed); err != nil {
			a.fail(w, r, err)
			return
		}
	}
	stats, err := a.cat.MostBlocked(r.Context(), f)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	items := make([]map[string]any, 0, len(stats))
	for _, s := range stats {
		items = append(items, map[string]any{"feed": s.Feed, "format": string(s.Ref.Format), "package": s.Ref.Name,
			"version": s.Version, "count": s.Count, "principals": s.Principals, "first_at": s.FirstAt.UTC(), "last_at": s.LastAt.UTC()})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}
