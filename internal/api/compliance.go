package api

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Masterminds/semver/v3"
	"github.com/go-chi/chi/v5"

	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/sbom"
)

// ComplianceSource backs the SBOM, usage and changes reports; *catalog.Catalog implements it.
type ComplianceSource interface {
	FeedInventory(ctx context.Context, feed string, now time.Time) ([]catalog.InventoryEntry, error)
	PackageUsage(ctx context.Context, q catalog.UsageQuery) ([]catalog.UsageRow, error)
	FeedChanges(ctx context.Context, feed string, since, until time.Time) ([]catalog.Change, error)
}

// Reports read data every signed-in user can already see version by version on package pages, so they need
// no audit group.
func (a *API) requireCompliance(r *http.Request) error {
	if _, err := principal(r); err != nil {
		return err
	}
	if a.compliance == nil {
		return &apiError{http.StatusNotFound, "not_found", "reports are not available"}
	}
	return nil
}

func (a *API) requestLink(id core.ID) string {
	if a.publicURL == "" {
		return ""
	}
	return fmt.Sprintf("%s/requests/%d", a.publicURL, id)
}

// feedSBOM serves GET /feeds/{feed}/sbom: the feed's inventory as CycloneDX 1.6 JSON.
func (a *API) feedSBOM(w http.ResponseWriter, r *http.Request) {
	if err := a.requireCompliance(r); err != nil {
		a.fail(w, r, err)
		return
	}
	feed, now := chi.URLParam(r, "feed"), a.now().UTC()
	entries, err := a.compliance.FeedInventory(r.Context(), feed, now)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	o := sbom.Options{Feed: feed, At: now}
	if a.publicURL != "" {
		o.RequestURL = a.requestLink
	}
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="yardlock-%s-%s.cdx.json"`, feed, now.Format("20060102")))
	w.Header().Set("Content-Type", "application/vnd.cyclonedx+json; version=1.6")
	w.WriteHeader(http.StatusOK)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(sbom.Build(entries, o))
}

// sinceParam reads a duration such as 90d, 12h or 2w, or an RFC 3339 time; empty gives def before now.
func sinceParam(r *http.Request, name string, now time.Time, def time.Duration) (time.Time, error) {
	s := r.URL.Query().Get(name)
	if s == "" {
		return now.Add(-def), nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	if t, err := time.Parse(time.DateOnly, s); err == nil {
		return t, nil
	}
	d, err := ParseAge(s)
	if err != nil {
		return time.Time{}, badRequest(name + " must be a duration such as 30d or 12h, a date or an RFC 3339 time")
	}
	return now.Add(-d), nil
}

// ParseAge parses a duration with day (d) and week (w) units as well as Go's own (h, m, s).
func ParseAge(s string) (time.Duration, error) {
	unit := map[byte]time.Duration{'d': 24 * time.Hour, 'w': 7 * 24 * time.Hour}
	if n := len(s); n > 1 {
		if u, ok := unit[s[n-1]]; ok {
			k, err := strconv.Atoi(s[:n-1])
			if err != nil || k < 0 {
				return 0, fmt.Errorf("invalid duration %q", s)
			}
			return time.Duration(k) * u, nil
		}
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("invalid duration %q", s)
	}
	return d, nil
}

// packageUsage serves GET /packages/{format}/{name}/usage: who pulled which version from which feed.
// version= (repeatable; for OCI also a tag) selects exact versions, range= a semver constraint; feed= and since=
// narrow it.
func (a *API) packageUsage(w http.ResponseWriter, r *http.Request) {
	if err := a.requireCompliance(r); err != nil {
		a.fail(w, r, err)
		return
	}
	ref, err := packageRef(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	q := r.URL.Query()
	now := a.now().UTC()
	since, err := sinceParam(r, "since", now, 90*24*time.Hour)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	var constraint *semver.Constraints
	if s := q.Get("range"); s != "" {
		if constraint, err = semver.NewConstraint(s); err != nil {
			a.fail(w, r, badRequest("range is not a semver constraint: "+err.Error()))
			return
		}
	}
	pkg, err := a.cat.GetPackage(r.Context(), ref)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	uq := catalog.UsageQuery{PackageID: pkg.ID, Feed: q.Get("feed"), Since: since}
	for _, name := range q["version"] {
		v, err := a.resolveKnown(r, core.VersionKey{Ref: ref, Version: name})
		if err != nil {
			a.fail(w, r, err)
			return
		}
		uq.Versions = append(uq.Versions, v.ID)
	}
	rows, err := a.compliance.PackageUsage(r.Context(), uq)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	items := make([]map[string]any, 0, len(rows))
	clients := map[string]bool{}
	for _, u := range rows {
		if constraint != nil {
			sv, err := semver.NewVersion(u.Version)
			if err != nil || !constraint.Check(sv) {
				continue
			}
		}
		clients[u.Client] = true
		items = append(items, usageView(u))
	}
	writeJSON(w, http.StatusOK, map[string]any{"format": string(ref.Format), "name": ref.Name, "since": since,
		"clients": len(clients), "items": items})
}

func usageView(u catalog.UsageRow) map[string]any {
	out := map[string]any{"version_id": u.VersionID, "version": u.Version, "feed": u.Feed, "client": nil, "client_name": nil,
		"first_pulled_at": u.FirstAt.UTC(), "last_pulled_at": u.LastAt.UTC(), "pulls": u.Pulls}
	if u.Client != "" {
		out["client"] = u.Client
		out["client_name"] = clientName(u.Client, u.ClientDisplay)
	}
	return out
}

// clientName is the readable name of a pulling client: its display name (a GitLab project path for CI job
// tokens), else its subject.
func clientName(subject, display string) string {
	if display != "" {
		return display
	}
	return subject
}

// feedChanges serves GET /feeds/{feed}/changes: what was approved, promoted, rejected, revoked or expired in
// the period, as JSON or, with format=csv, as CSV for spreadsheets.
func (a *API) feedChanges(w http.ResponseWriter, r *http.Request) {
	if err := a.requireCompliance(r); err != nil {
		a.fail(w, r, err)
		return
	}
	now := a.now().UTC()
	since, err := sinceParam(r, "since", now, 30*24*time.Hour)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	until := now
	if r.URL.Query().Get("until") != "" {
		if until, err = sinceParam(r, "until", now, 0); err != nil {
			a.fail(w, r, err)
			return
		}
	}
	if !since.Before(until) {
		a.fail(w, r, badRequest("since must be before until"))
		return
	}
	feed := chi.URLParam(r, "feed")
	changes, err := a.compliance.FeedChanges(r.Context(), feed, since, until)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	switch f := r.URL.Query().Get("format"); f {
	case "csv":
		a.changesCSV(w, feed, since, until, changes)
	case "", "json":
		items := make([]map[string]any, 0, len(changes))
		for _, c := range changes {
			items = append(items, a.changeView(c))
		}
		writeJSON(w, http.StatusOK, map[string]any{"feed": feed, "since": since, "until": until, "items": items})
	default:
		a.fail(w, r, badRequest("format must be json or csv"))
	}
}

func (a *API) changeView(c catalog.Change) map[string]any {
	out := map[string]any{"at": c.At.UTC(), "change": string(c.Kind), "version_id": c.Version.ID,
		"format": string(c.Version.Ref.Format), "package": c.Version.Ref.Name, "version": c.Version.Name,
		"digest": nil, "actor": nil, "actor_name": nil, "reason": c.Reason, "request_id": nil, "source_feed": nil}
	if c.Version.Digest != "" {
		out["digest"] = string(c.Version.Digest)
	}
	if c.Actor != "" {
		out["actor"], out["actor_name"] = c.Actor, c.ActorLabel
	}
	if c.RequestID != 0 {
		out["request_id"] = c.RequestID
		if l := a.requestLink(c.RequestID); l != "" {
			out["request_url"] = l
		}
	}
	if c.SourceFeed != "" {
		out["source_feed"] = c.SourceFeed
	}
	return out
}

func (a *API) changesCSV(w http.ResponseWriter, feed string, since, until time.Time, changes []catalog.Change) {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="yardlock-%s-changes-%s-%s.csv"`,
		feed, since.Format("20060102"), until.Format("20060102")))
	w.WriteHeader(http.StatusOK)
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"at", "change", "format", "package", "version", "digest", "by", "reason", "request", "source_feed"})
	for _, c := range changes {
		req := ""
		if c.RequestID != 0 {
			req = a.requestLink(c.RequestID)
			if req == "" {
				req = strconv.FormatInt(int64(c.RequestID), 10)
			}
		}
		_ = cw.Write([]string{c.At.UTC().Format(time.RFC3339), string(c.Kind), string(c.Version.Ref.Format),
			c.Version.Ref.Name, c.Version.Name, string(c.Version.Digest), csvSafe(c.ActorLabel), csvSafe(c.Reason), req, c.SourceFeed})
	}
	cw.Flush()
}

// csvSafe stops a spreadsheet from reading free text as a formula.
func csvSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}
