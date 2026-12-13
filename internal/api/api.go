// Package api implements the management API handlers for requests, decisions and promotion.
package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/BlackWebWolf/yardlock/internal/approval"
	"github.com/BlackWebWolf/yardlock/internal/auth"
	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

const (
	maxBody      = 1 << 20
	defaultLimit = 50
	maxLimit     = 500
	prefix       = "/api/v1"
)

// Hooks are the integration points for work that follows API mutations (blob promotion, scans).
// Errors are logged and never fail the API call, so implementations must be retryable.
type Hooks interface {
	OnRequestCreated(ctx context.Context, r core.Request) error
	OnDecision(ctx context.Context, e core.DecisionEvent) error
	// OnRequestCompleted runs once a request has no pending item left (status decided), after the
	// OnDecision calls of the decision that settled it.
	OnRequestCompleted(ctx context.Context, r core.Request) error
}

type noHooks struct{}

func (noHooks) OnRequestCreated(context.Context, core.Request) error   { return nil }
func (noHooks) OnDecision(context.Context, core.DecisionEvent) error   { return nil }
func (noHooks) OnRequestCompleted(context.Context, core.Request) error { return nil }

type Options struct {
	Catalog core.Catalog
	// Flow performs decisions atomically; nil = Catalog, which must then implement core.ApprovalFlow.
	Flow   core.ApprovalFlow
	Hooks  Hooks
	Logger *slog.Logger
	Now    func() time.Time
	// VerifyScan fills ScanVerdict.signature_valid; nil omits the field.
	VerifyScan func(core.ScanVerdict) bool
	// Audit backs /audit/export and /audit/verify; nil disables them.
	Audit core.AuditLog
	// AuditGroups may read the audit log; empty = "auditor" and "admin".
	AuditGroups []string
	// Notifier receives break-glass alerts; nil = Hooks when it implements core.Notifier.
	Notifier core.Notifier
	// Queries backs /requests?feed=, /approvals/queue and /approvals/promotable; nil = Catalog when it implements Queries.
	Queries Queries
	// Promoter gates promotions on the target feed (F09); nil = Catalog.Promote without the gate.
	Promoter Promoter
	// ProtectedRefFeeds accept pipelines only from protected refs (F05).
	ProtectedRefFeeds []string
	// RevokerGroups may revoke in any feed without approving anywhere (F23).
	RevokerGroups []string
	// Discover records a version the catalog does not know yet after checking it exists upstream, so a
	// request can name it (formats without a metadata crawl); nil = only known versions can be requested.
	Discover func(ctx context.Context, k core.VersionKey) (core.Version, error)
	// PublicURL is the UI origin, e.g. https://yardlock.example.com, for request links in reports; empty
	// leaves them out.
	PublicURL string
}

// Promoter is satisfied by *approval.Promotions.
type Promoter interface {
	Promote(ctx context.Context, d core.Decision) (approval.PromotionResult, error)
}

type API struct {
	cat    core.Catalog
	flow   core.ApprovalFlow
	hooks  Hooks
	log    *slog.Logger
	now    func() time.Time
	verify func(core.ScanVerdict) bool

	audit       core.AuditLog
	auditGroups []string
	notifier    core.Notifier
	queries     Queries

	promoter          Promoter
	protectedRefFeeds []string
	revokerGroups     []string
	discover          func(ctx context.Context, k core.VersionKey) (core.Version, error)
	meta              MetaSource
	scanRuns          ScanRunSource
	openRequests      OpenRequestSource
	rejectedFeeds     RejectedFeedSource
	compliance        ComplianceSource
	monitor           MonitorSource
	publicURL         string
}

// MetaSource supplies the OCI structure of versions; *catalog.Catalog implements it.
type MetaSource interface {
	VersionMeta(ctx context.Context, ids []core.ID) (map[core.ID]catalog.VersionMeta, error)
}

// ScanRunSource lists a version's verdicts with their run ids, oldest first; *catalog.Catalog implements it.
type ScanRunSource interface {
	ListScanRuns(ctx context.Context, versionID core.ID) ([]catalog.ScanRun, error)
}

func New(o Options) *API {
	a := &API{cat: o.Catalog, flow: o.Flow, hooks: o.Hooks, log: o.Logger, now: o.Now, verify: o.VerifyScan, audit: o.Audit, auditGroups: o.AuditGroups,
		notifier: o.Notifier, queries: o.Queries, promoter: o.Promoter, protectedRefFeeds: o.ProtectedRefFeeds, revokerGroups: o.RevokerGroups, discover: o.Discover}
	if a.flow == nil {
		a.flow, _ = o.Catalog.(core.ApprovalFlow)
	}
	if a.queries == nil {
		a.queries, _ = o.Catalog.(Queries)
	}
	a.meta, _ = o.Catalog.(MetaSource)
	a.scanRuns, _ = o.Catalog.(ScanRunSource)
	a.openRequests, _ = o.Catalog.(OpenRequestSource)
	a.rejectedFeeds, _ = o.Catalog.(RejectedFeedSource)
	a.compliance, _ = o.Catalog.(ComplianceSource)
	a.monitor, _ = o.Catalog.(MonitorSource)
	a.publicURL = strings.TrimRight(o.PublicURL, "/")
	if len(a.auditGroups) == 0 {
		a.auditGroups = DefaultAuditGroups
	}
	if a.hooks == nil {
		a.hooks = noHooks{}
	}
	if a.notifier == nil {
		a.notifier, _ = a.hooks.(core.Notifier)
	}
	if a.log == nil {
		a.log = slog.Default()
	}
	if a.now == nil {
		a.now = time.Now
	}
	return a
}

// Mount registers the routes under /api/v1. The router must already run the authentication middleware.
func (a *API) Mount(r chi.Router) {
	r.Route(prefix, func(r chi.Router) {
		r.Use(csrf)
		r.Get("/packages", a.searchPackages)
		r.Get("/packages/{format}/{name}", a.getPackage)
		r.Get("/packages/{format}/{name}/versions", a.listPackageVersions)
		r.Get("/packages/{format}/{name}/versions/resolve", a.resolvePackageVersion)
		r.Get("/packages/{format}/{name}/usage", a.packageUsage)
		r.Get("/feeds", a.listFeeds)
		r.Get("/feeds/{feed}", a.getFeed)
		r.Get("/feeds/{feed}/sbom", a.feedSBOM)
		r.Get("/feeds/{feed}/changes", a.feedChanges)
		r.Post("/versions/{id}/revoke", a.revoke)
		r.Get("/versions/{id}/monitor", a.versionMonitor)
		r.Post("/versions/{id}/accepted-findings", a.acceptFinding)
		r.Get("/audit/export", a.exportAudit)
		r.Get("/audit/verify", a.verifyAudit)
		r.Get("/audit/events", a.listAuditEvents)
		r.Get("/stats/blocked", a.blockedStats)
		r.Get("/stats/expiring", a.expiringStats)
		r.Get("/stats/scans", a.scanStats)
		r.Get("/requests", a.listRequests)
		r.Post("/requests", a.createRequest)
		r.Post("/requests/parse", a.parseLockfile)
		r.Get("/approvals/queue", a.approvalQueue)
		r.Get("/approvals/promotable", a.promotable)
		r.Get("/requests/{id}", a.getRequest)
		r.Post("/requests/{id}/decision", a.decide)
		r.Post("/requests/{id}/comments", a.addComment)
		r.Post("/versions/{id}/promote", a.promote)
		r.Get("/versions/{id}/scans", a.listVersionScans)
		r.Get("/versions/{id}/scans/{scan}/findings", a.listScanFindings)
	})
}

// csrf enforces ADR 0008: cookie-authenticated unsafe requests need X-Yardlock-CSRF; bearer requests are exempt.
func csrf(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
		default:
			if r.Header.Get("Authorization") == "" && r.Header.Get("X-Yardlock-CSRF") == "" {
				writeError(w, http.StatusForbidden, "forbidden", "missing X-Yardlock-CSRF header")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

type apiError struct {
	status  int
	code    string
	message string
}

func (e *apiError) Error() string { return e.message }

func badRequest(msg string) error { return &apiError{http.StatusBadRequest, "invalid", msg} }
func forbidden(msg string) error  { return &apiError{http.StatusForbidden, "forbidden", msg} }

func (a *API) fail(w http.ResponseWriter, r *http.Request, err error) {
	var ae *apiError
	var re *revokedError
	status, code := http.StatusInternalServerError, "internal"
	msg := "internal error"
	if errors.As(err, &re) {
		a.log.WarnContext(r.Context(), "api error", "err", err, "status", http.StatusConflict, "code", codeVersionRevoked,
			"method", r.Method, "path", r.URL.Path)
		writeJSON(w, http.StatusConflict, map[string]any{"code": codeVersionRevoked, "message": re.Error(),
			"request_id": newRequestID(), "refused_items": re.items})
		return
	}
	if errors.As(err, &ae) {
		status, code, msg = ae.status, ae.code, ae.message
	} else {
		for _, m := range sentinels {
			if errors.Is(err, m.err) {
				status, code, msg = m.status, m.code, m.message
				break
			}
		}
		if code == "invalid" {
			if reason := invalidReason(err); reason != "" {
				msg += ": " + reason
			}
		}
	}
	id := newRequestID()
	level := slog.LevelWarn
	if status >= http.StatusInternalServerError {
		level = slog.LevelError
	}
	a.log.Log(r.Context(), level, "api error", "err", err, "request_id", id, "status", status, "code", code,
		"method", r.Method, "path", r.URL.Path)
	w.Header().Set("X-Request-Id", id)
	writeJSON(w, status, map[string]string{"code": code, "message": msg, "request_id": id})
}

// invalidReason returns the text of the outermost error built as fmt.Errorf("%w: ...", core.ErrInvalid, ...):
// validation messages are written for the client, while context added by outer wrappers stays in the log.
func invalidReason(err error) string {
	const maxReason = 512
	prefix := core.ErrInvalid.Error() + ": "
	queue := []error{err}
	for len(queue) > 0 {
		e := queue[0]
		queue = queue[1:]
		if reason, ok := strings.CutPrefix(e.Error(), prefix); ok && errors.Is(e, core.ErrInvalid) {
			if len(reason) > maxReason {
				reason = reason[:maxReason] + "..."
			}
			return strings.ToValidUTF8(reason, "")
		}
		switch u := e.(type) {
		case interface{ Unwrap() error }:
			if n := u.Unwrap(); n != nil {
				queue = append(queue, n)
			}
		case interface{ Unwrap() []error }:
			queue = append(queue, u.Unwrap()...)
		}
	}
	return ""
}

func newRequestID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// sentinels maps core errors to stable codes and fixed messages; wrapped detail is logged, never returned.
var sentinels = []struct {
	err     error
	status  int
	code    string
	message string
}{
	{core.ErrNotFound, http.StatusNotFound, "not_found", "not found"},
	{core.ErrAlreadyExists, http.StatusConflict, "already_exists", "already exists"},
	{core.ErrInvalid, http.StatusBadRequest, "invalid", "invalid request"},
	{core.ErrInvalidTransition, http.StatusConflict, "invalid_transition", "invalid state transition"},
	{core.ErrNotApproved, http.StatusConflict, "not_approved", "not approved"},
	{core.ErrDigestMismatch, http.StatusConflict, "digest_mismatch", "digest mismatch"},
	{core.ErrSelfApproval, http.StatusForbidden, "self_approval", "requesters cannot decide their own requests"},
	{core.ErrUnauthenticated, http.StatusUnauthorized, "unauthenticated", "authentication required"},
	{core.ErrForbidden, http.StatusForbidden, "forbidden", "forbidden"},
	{core.ErrConflict, http.StatusConflict, "conflict", "conflict with current state"},
	{core.ErrUpstream, http.StatusBadGateway, "upstream", "upstream error"},
	{core.ErrScansMissing, http.StatusConflict, "scans_missing",
		"no check has reported on this version since it was requested; set override_scans (yardlock approve --override-scans) to approve without one"},
	{core.ErrHeld, http.StatusConflict, "held",
		"this step is held by the feed's release-age gate; policy decides it when the hold ends, a person cannot waive it"},
	{core.ErrStepNotOpen, http.StatusConflict, "step_not_open",
		"the request has not reached this feed yet: an earlier step of its chain is undecided"},
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]string{"code": code, "message": msg})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func decodeBody(w http.ResponseWriter, r *http.Request, v any) error {
	if mt, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";"); strings.TrimSpace(mt) != "application/json" {
		return badRequest("Content-Type must be application/json")
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	if err := dec.Decode(v); err != nil {
		return badRequest("malformed JSON body: " + err.Error())
	}
	if dec.More() {
		return badRequest("unexpected data after JSON body")
	}
	return nil
}

func principal(r *http.Request) (core.Principal, error) {
	p, ok := auth.PrincipalFrom(r.Context())
	if !ok {
		return core.Principal{}, core.ErrUnauthenticated
	}
	return p, nil
}

func pathID(r *http.Request) (core.ID, error) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id < 1 {
		return 0, badRequest("invalid id")
	}
	return core.ID(id), nil
}

func isApprover(p core.Principal, f core.Feed) bool {
	return slices.ContainsFunc(f.ApproverGroups, func(g string) bool { return slices.Contains(p.Groups, g) })
}

func (a *API) isRevoker(p core.Principal) bool {
	return slices.ContainsFunc(a.revokerGroups, func(g string) bool { return slices.Contains(p.Groups, g) })
}

// requireProtectedRef refuses pipelines from unprotected refs on the protected-ref feeds (F05). The verifier decides
// RefProtected (GitLab ref_protected="true", GitHub configured refs/environments); anything else is unprotected.
func (a *API) requireProtectedRef(r *http.Request, p core.Principal, feeds []string) error {
	if p.Kind != core.PrincipalPipeline {
		return nil
	}
	if info, ok := auth.PipelineFrom(r.Context()); ok && info.RefProtected {
		return nil
	}
	for _, f := range feeds {
		if slices.Contains(a.protectedRefFeeds, f) {
			return &apiError{http.StatusForbidden, "protected_ref_required", "feed " + f + " accepts pipelines only from protected refs"}
		}
	}
	return nil
}

func ciContext(r *http.Request) *core.CIContext {
	info, ok := auth.PipelineFrom(r.Context())
	if !ok {
		return nil
	}
	return &core.CIContext{ProjectPath: info.ProjectPath, PipelineID: info.PipelineID, JobID: info.JobID,
		Ref: info.Ref, RefType: info.RefType, RefProtected: info.RefProtected, UserLogin: info.UserLogin, UserEmail: info.UserEmail}
}

func pipelineOrigins(r *http.Request) []string {
	info, ok := auth.PipelineFrom(r.Context())
	if !ok {
		return nil
	}
	return slices.Clone(info.OriginRequesters)
}

// requireApprover fails closed: a feed with no approver groups admits nobody.
func requireApprover(p core.Principal, feeds []core.Feed) error {
	for _, f := range feeds {
		if !isApprover(p, f) {
			return forbidden("not an approver of feed " + f.Name)
		}
	}
	return nil
}
