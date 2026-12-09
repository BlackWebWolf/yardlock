package api

import (
	"cmp"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

const (
	defaultRunFindings = 100
	maxErrorLen        = 1000
)

// actions lists what p may do with v now: promote_to mirrors the checks of POST /versions/{id}/promote
// (source approval, approver rights, F05 protected refs) and request_for every feed v is not active in.
// The F09 gate may still turn a promotion into a pending request (202).
func (a *API) actions(r *http.Request, p core.Principal, v core.Version, feeds []core.Feed, aps []core.FeedApproval) map[string]any {
	servable := v.State == core.StateApproved && (v.ExpiresAt == nil || a.now().Before(*v.ExpiresAt))
	// An expired version keeps its unrevoked feed rows but is served nowhere, so it can be requested again.
	active := map[core.ID]bool{}
	for _, ap := range aps {
		if ap.Active() && servable {
			active[ap.FeedID] = true
		}
	}
	promote, request := []string{}, []string{}
	for _, f := range feeds {
		if active[f.ID] {
			continue
		}
		if v.State != core.StateRevoked {
			request = append(request, f.Name)
		}
		if servable && f.PromotesFrom != nil && active[*f.PromotesFrom] && isApprover(p, f) &&
			a.requireProtectedRef(r, p, []string{f.Name}) == nil {
			promote = append(promote, f.Name)
		}
	}
	return map[string]any{"promote_to": promote, "request_for": request}
}

func (a *API) versionScanRuns(r *http.Request) (core.Version, []catalog.ScanRun, error) {
	if _, err := principal(r); err != nil {
		return core.Version{}, nil, err
	}
	id, err := pathID(r)
	if err != nil {
		return core.Version{}, nil, err
	}
	if a.scanRuns == nil {
		return core.Version{}, nil, errNoQueries
	}
	v, err := a.cat.GetVersionByID(r.Context(), id)
	if err != nil {
		return v, nil, err
	}
	runs, err := a.scanRuns.ListScanRuns(r.Context(), id)
	return v, runs, err
}

func offsetCursor(r *http.Request) (int, error) {
	c := r.URL.Query().Get("cursor")
	if c == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(c)
	if err != nil || n < 0 {
		return 0, badRequest("invalid cursor")
	}
	return n, nil
}

// listVersionScans returns the version's scan runs newest first, each with up to findings_limit
// findings (most severe first); GET .../scans/{scan}/findings pages the rest.
func (a *API) listVersionScans(w http.ResponseWriter, r *http.Request) {
	_, runs, err := a.versionScanRuns(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	limit, err := limitParam(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	fl := defaultRunFindings
	if s := r.URL.Query().Get("findings_limit"); s != "" {
		if fl, err = strconv.Atoi(s); err != nil || fl < 0 || fl > maxLimit {
			a.fail(w, r, badRequest("findings_limit must be 0 to 500"))
			return
		}
	}
	before := int64(0)
	if c := r.URL.Query().Get("cursor"); c != "" {
		if before, err = strconv.ParseInt(c, 10, 64); err != nil || before < 1 {
			a.fail(w, r, badRequest("invalid cursor"))
			return
		}
	}
	items := []map[string]any{}
	next := ""
	for _, run := range slices.Backward(runs) {
		if before > 0 && run.ID >= before {
			continue
		}
		if len(items) == limit {
			next = strconv.FormatInt(items[limit-1]["id"].(int64), 10)
			break
		}
		items = append(items, a.scanRunView(run, fl))
	}
	pageResponse(w, items, next)
}

func (a *API) listScanFindings(w http.ResponseWriter, r *http.Request) {
	_, runs, err := a.versionScanRuns(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	sid, err := strconv.ParseInt(chi.URLParam(r, "scan"), 10, 64)
	if err != nil || sid < 1 {
		a.fail(w, r, badRequest("invalid scan id"))
		return
	}
	limit, err := limitParam(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	off, err := offsetCursor(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	i := slices.IndexFunc(runs, func(x catalog.ScanRun) bool { return x.ID == sid })
	if i < 0 {
		a.fail(w, r, core.ErrNotFound)
		return
	}
	page, next := findingsPage(runs[i].Verdict.Findings, off, limit)
	pageResponse(w, page, next)
}

func (a *API) scanRunView(run catalog.ScanRun, findingsLimit int) map[string]any {
	s := run.Verdict
	counts := map[string]int{}
	for i := core.SeverityUnknown; i <= core.SeverityCritical; i++ {
		counts[i.String()] = 0
	}
	for _, f := range s.Findings {
		counts[f.Severity.String()]++
	}
	out := map[string]any{
		"id": run.ID, "version_id": s.VersionID, "scanner": s.Scanner, "status": string(s.Status), "summary": s.Summary,
		"digest": nil, "started_at": s.StartedAt.UTC(), "finished_at": s.FinishedAt.UTC(), "key_id": nil, "signed_at": nil,
		"signature_valid": len(s.Signature) > 0 && a.verify != nil && a.verify(s), "severity_counts": counts,
		"max_severity": s.MaxSeverity().String(), "findings_total": len(s.Findings), "error": nil,
	}
	if s.Digest != "" {
		out["digest"] = string(s.Digest)
	}
	if len(s.Signature) > 0 {
		out["key_id"], out["signed_at"] = s.KeyID, s.SignedAt.UTC()
	}
	if s.Status == core.VerdictError {
		msg := sanitizeScanError(s.Summary)
		out["summary"], out["error"] = msg, msg
	}
	var next string
	out["findings"], next = findingsPage(s.Findings, 0, findingsLimit)
	if next != "" {
		out["findings_next_cursor"] = next
	}
	return out
}

// findingsPage orders findings most severe first (then by id) and returns [off, off+limit).
func findingsPage(fs []core.Finding, off, limit int) ([]map[string]any, string) {
	sorted := slices.Clone(fs)
	slices.SortStableFunc(sorted, func(a, b core.Finding) int {
		return cmp.Or(cmp.Compare(b.Severity, a.Severity), strings.Compare(a.ID, b.ID))
	})
	end := min(off+limit, len(sorted))
	out := []map[string]any{}
	for _, f := range sorted[min(off, len(sorted)):end] {
		out = append(out, findingView(f))
	}
	next := ""
	if end < len(sorted) {
		next = strconv.Itoa(end)
	}
	return out, next
}

// findingView splits the vulnerability scanners' "pkg@version: title" into package and installed_version.
func findingView(f core.Finding) map[string]any {
	title, pkg, installed := f.Title, "", ""
	if head, rest, ok := strings.Cut(f.Title, ": "); ok && !strings.ContainsAny(head, " \t") {
		if i := strings.LastIndex(head, "@"); i > 0 && i < len(head)-1 {
			pkg, installed, title = head[:i], head[i+1:], rest
		}
	}
	out := map[string]any{"id": f.ID, "severity": f.Severity.String(), "title": title}
	for k, v := range map[string]string{"package": pkg, "installed_version": installed, "fixed_version": f.FixedIn,
		"url": f.URL, "description": f.Description} {
		if v != "" {
			out[k] = v
		}
	}
	return out
}

var absPath = regexp.MustCompile(`(^|[\s"'=(\[])(/[^\s"'()\[\],;]+)`)

// sanitizeScanError strips absolute paths (scanner work directories, mounts) from a raw scanner error,
// keeping each path's last element, and bounds its length.
func sanitizeScanError(s string) string {
	s = absPath.ReplaceAllStringFunc(s, func(m string) string {
		sub := absPath.FindStringSubmatch(m)
		p := strings.TrimRight(sub[2], "/:.")
		base := p[strings.LastIndex(p, "/")+1:]
		if base == "" {
			return sub[1] + "…"
		}
		return sub[1] + "…/" + base + strings.TrimPrefix(sub[2], p)
	})
	if r := []rune(s); len(r) > maxErrorLen {
		s = string(r[:maxErrorLen]) + "…"
	}
	return s
}
