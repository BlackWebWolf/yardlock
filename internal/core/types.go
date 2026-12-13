// Package core holds the domain types and interfaces shared by every Yardlock component.
package core

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

type Format string

const (
	FormatTerraform Format = "terraform"
	FormatNPM       Format = "npm"
	FormatOCI       Format = "oci"
	FormatRaw       Format = "raw"
	FormatGo        Format = "go"
	// FormatTerraformModule is a module registry module; names are "<namespace>/<name>/<system>".
	FormatTerraformModule Format = "terraform-module"
	FormatHelm            Format = "helm"
)

func (f Format) Valid() bool {
	switch f {
	case FormatTerraform, FormatNPM, FormatOCI, FormatRaw, FormatGo, FormatTerraformModule, FormatHelm:
		return true
	}
	return false
}

// PackageRef identifies a package independent of version. Name is the format's
// canonical name: "hashicorp/aws", "lodash", "@scope/pkg", "docker.io/library/alpine",
// the normalised URL for raw, the module path for go, "<repo-alias>/<chart>" for a Helm HTTP repository chart or
// "<registry>/<path>/<chart>" for a Helm chart stored in an OCI registry.
type PackageRef struct {
	Format Format
	Name   string
}

func (p PackageRef) String() string { return string(p.Format) + ":" + p.Name }

// Digest is "<algo>:<lowercase hex>", e.g. "sha256:ab12...". It is the blob key.
type Digest string

type ID int64

type Package struct {
	ID        ID
	Ref       PackageRef
	Upstream  string // base URL of the upstream registry
	CreatedAt time.Time
}

// Version is one immutable release. Digest is pinned on first fetch and never
// changes. For OCI, Name is the manifest digest; tags are aliases (VersionAlias).
// For Terraform providers one Version covers all platforms; per-platform
// archives are separate blobs listed in VersionFile.
type Version struct {
	ID                  ID
	PackageID           ID
	Ref                 PackageRef
	Name                string
	Digest              Digest // empty until first fetch
	Size                int64
	UpstreamPublishedAt *time.Time
	State               VersionState
	DiscoveredAt        time.Time
	StateChangedAt      time.Time
	// RequestedAt is when the version last entered requested; nil if that was before migration 0023.
	RequestedAt *time.Time
	// ExpiresAt is the global approval expiry (ADR 0004); nil = never. At
	// ExpiresAt the version goes Approved -> Expired and leaves every feed.
	ExpiresAt *time.Time
	// BlobsPending is true from approval until the promote job has copied every blob to approved/.
	BlobsPending bool
}

// Servable reports whether the version may be served from any feed at now;
// the feed must additionally hold an active FeedApproval.
func (v Version) Servable(now time.Time) bool {
	return v.Approved(now) && !v.BlobsPending
}

// Approved reports whether the version holds a live approval at now, whether or not the promote job has
// copied its blobs yet. Promotion needs only this (ADR 0007): serving still waits for the blobs.
func (v Version) Approved(now time.Time) bool {
	return v.State.Servable() && (v.ExpiresAt == nil || now.Before(*v.ExpiresAt))
}

// VersionFile is one blob belonging to a version (tarball, provider zip,
// OCI layer/config, raw binary). Each is pinned and promoted independently.
type VersionFile struct {
	VersionID ID
	Path      string // format-specific, e.g. "terraform-provider-aws_6.0.0_linux_amd64.zip"
	Digest    Digest
	Size      int64
	MediaType string
	URL       string // upstream source, when known
	H1        string // Terraform "h1:" hash of the unpacked archive; empty if not computed
}

type VersionAlias struct {
	PackageID ID
	Alias     string // e.g. OCI tag "3.20", npm dist-tag "latest"
	VersionID ID
}

// AliasObservation is one alias -> version mapping seen over [FirstSeen, LastSeen].
// For OCI, VersionName is the manifest digest the tag pointed at.
type AliasObservation struct {
	PackageID   ID
	Alias       string
	VersionID   ID
	VersionName string
	Digest      Digest
	FirstSeen   time.Time
	LastSeen    time.Time
}

type VersionKey struct {
	Ref     PackageRef
	Version string
}

func (k VersionKey) String() string { return k.Ref.String() + "@" + k.Version }

type Feed struct {
	ID   ID
	Name string // "prod", "staging", "sandbox"
	// MinReleaseAge is the release-age gate; versions published more recently are held.
	MinReleaseAge time.Duration
	// DefaultApprovalTTL feeds the global expiry (ADR 0004); zero means no expiry.
	DefaultApprovalTTL time.Duration
	// PromotesFrom is the source feed for one-action promotion (ADR 0007); nil = none.
	PromotesFrom  *ID
	PromotionMode PromotionMode
	// PromotionMinAge: with PromotionAuto, promote after this long in the source
	// feed with no new findings.
	PromotionMinAge time.Duration
	// ApproverGroups are the Principal.Groups allowed to approve or promote into
	// this feed; empty = nobody (fail closed).
	ApproverGroups []string
	CreatedAt      time.Time
	// Mode is "enforce" or "shadow" as stored from a feeds file; "" = not set there (YARDLOCK_FEED_MODES, else enforce).
	Mode string
	// Monitor is what happens when a re-scan finds something new on an approved version.
	Monitor FeedMonitor
}

type PromotionMode string

const (
	PromotionManual PromotionMode = "manual"
	PromotionAuto   PromotionMode = "auto"
)

// DefaultExpiry returns the global expiry for an approval at approvedAt into
// feeds: the earliest feed default wins; nil if no feed has a TTL.
func DefaultExpiry(approvedAt time.Time, feeds []Feed) *time.Time {
	var out *time.Time
	for _, f := range feeds {
		if f.DefaultApprovalTTL <= 0 {
			continue
		}
		t := approvedAt.Add(f.DefaultApprovalTTL)
		if out == nil || t.Before(*out) {
			out = &t
		}
	}
	return out
}

// FeedApproval makes an Approved version visible in one feed. A feed serves a
// version only if Version.Servable and its FeedApproval is Active. There is no
// per-feed expiry: expiry is global (Version.ExpiresAt).
type FeedApproval struct {
	FeedID     ID
	FeedName   string // filled on read
	VersionID  ID
	DecisionID ID
	ApprovedAt time.Time
	// PromotedFrom is the source feed when this row came from a promotion.
	PromotedFrom *ID
	RevokedAt    *time.Time
}

func (a FeedApproval) Active() bool { return a.RevokedAt == nil }

// Principal is an authenticated caller (person via OIDC, pipeline via CI JWT, or API token).
type Principal struct {
	Subject string // stable unique id, e.g. "oidc:alice@example.com", "gitlab:project/123", "github:repo/456"
	Display string
	Kind    PrincipalKind
	Groups  []string
}

type PrincipalKind string

const (
	PrincipalUser     PrincipalKind = "user"
	PrincipalPipeline PrincipalKind = "pipeline"
	PrincipalToken    PrincipalKind = "token"
	PrincipalSystem   PrincipalKind = "system"
)

// SystemPrincipal is the Decider for policy-driven decisions.
var SystemPrincipal = Principal{Subject: "system:policy", Display: "policy", Kind: PrincipalSystem}

// RenewalPrincipal files renewal requests; it never decides them.
var RenewalPrincipal = Principal{Subject: "system:renewal", Display: "renewal", Kind: PrincipalSystem}

type RequestStatus string

const (
	RequestOpen      RequestStatus = "open"
	RequestScanning  RequestStatus = "scanning"
	RequestReview    RequestStatus = "needs_review"
	RequestDecided   RequestStatus = "decided"
	RequestCancelled RequestStatus = "cancelled"
)

// RequestKind: break_glass still needs an approver other than the requester; it is only flagged in
// audit and notifications. Policy treats seed as normal unless the feed's seed gate admits it.
// Renewal requests are filed by the renewal job only: approving an item extends the expiry of an
// approved version without a new fetch. Empty means normal.
type RequestKind string

const (
	RequestNormal     RequestKind = "normal"
	RequestSeed       RequestKind = "seed"
	RequestBreakGlass RequestKind = "break_glass"
	RequestRenewal    RequestKind = "renewal"
)

func (k RequestKind) Valid() bool {
	switch k {
	case RequestNormal, RequestSeed, RequestBreakGlass, RequestRenewal:
		return true
	}
	return false
}

// Request asks for one version or a batch to be approved into Feeds. All items
// share the same target feeds; a mixed-feed batch is two requests.
//
// A chain request (Target set) names the last feed of a promotes_from chain; Feeds is that chain from its
// head to Target, and every version is decided feed by feed: one item per version and feed, the next one
// filed when the previous feed approves. Target empty is a request decided in all of Feeds at once.
type Request struct {
	ID        ID
	Requester Principal
	Reason    string
	Feeds     []string
	Target    string
	Items     []RequestItem
	Status    RequestStatus
	// Kind is RequestNormal when empty.
	Kind RequestKind
	// OriginRequesters asked for the version in the feeds a promotion review came from; like Requester,
	// they cannot decide this request.
	OriginRequesters []string
	// ExpiresAt caps the global expiry of approvals from this request; the target
	// feeds' default still wins when earlier. nil = feed default.
	ExpiresAt *time.Time
	CreatedAt time.Time
	UpdatedAt time.Time
}

// RequestedBy reports whether subject asked for this request, directly or upstream of a promotion.
func (r Request) RequestedBy(subject string) bool {
	return r.Requester.Subject == subject || slices.Contains(r.OriginRequesters, subject)
}

// ItemFeeds are the feeds a decision on it approves: its own step of a chain request, else all of Feeds.
func (r Request) ItemFeeds(it RequestItem) []string {
	if it.Feed != "" {
		return []string{it.Feed}
	}
	return r.Feeds
}

// EmailOrigin is the origin requester recorded for a person known only by email (the user who triggered a
// pipeline); it blocks every identity that signed in with that verified email.
func EmailOrigin(email string) string { return "email:" + strings.ToLower(strings.TrimSpace(email)) }

// RequestItem is decided individually; rejecting one never blocks the others.
type RequestItem struct {
	ID        ID
	RequestID ID
	VersionID ID
	Key       VersionKey
	// Feed is the chain step this item decides; empty = every feed of its request.
	Feed    string
	Status  ItemStatus
	Outcome *Outcome // latest policy outcome; nil until evaluated
}

type ItemStatus string

const (
	ItemPending  ItemStatus = "pending"
	ItemApproved ItemStatus = "approved"
	ItemRejected ItemStatus = "rejected"
)

type Comment struct {
	ID        ID
	RequestID ID
	Author    Principal
	Body      string
	CreatedAt time.Time
}

type DecisionKind string

const (
	DecisionApprove DecisionKind = "approve"
	DecisionReject  DecisionKind = "reject"
	DecisionRevoke  DecisionKind = "revoke"
	// DecisionPromotion copies an active approval from SourceFeed into Feeds[0]
	// without new scan or review (ADR 0007). It has no RequestItemID.
	DecisionPromotion DecisionKind = "promotion"
)

// Decision records who decided what on one request item (or, for revoke and
// promotion, on a version). Decider.Subject must differ from the request's
// Requester.Subject (ErrSelfApproval); the DB cannot enforce this cheaply, so
// the approval flow (T31) must. Feeds must be a subset of the request's feeds.
type Decision struct {
	ID            ID
	RequestItemID ID // zero for revoke and promotion
	VersionID     ID
	Kind          DecisionKind
	Decider       Principal
	Feeds         []string
	SourceFeed    string // promotion only
	Reason        string
	// ExpiresAt sets Version.ExpiresAt on approve; ignored for promotion,
	// which never extends the global expiry.
	ExpiresAt *time.Time
	DecidedAt time.Time
	// CI is the pipeline context of a pipeline Decider; it is written to the audit event, not the decision row.
	CI *CIContext
	// OverrideScans: a person approved without scan verdicts (DecideInput.OverrideScans); audit event only.
	OverrideScans bool
	// Completed lists the requests a promotion decided by settling their last pending chain step; not stored.
	Completed []ID
}

// DecisionEvent describes one recorded decision; Request and Item are nil/zero for promotions.
type DecisionEvent struct {
	Decision Decision
	Version  Version
	Request  *Request
	Item     RequestItem
}

// CIContext is what a pipeline JWT says about the job that acted (F05).
type CIContext struct {
	ProjectPath  string
	PipelineID   string
	JobID        string
	Ref          string
	RefType      string
	RefProtected bool
	// UserLogin and UserEmail name the user who triggered the pipeline, when the token says so (or, for GitHub, config maps the login).
	UserLogin string
	UserEmail string
}

type Severity int

const (
	SeverityUnknown Severity = iota
	SeverityInfo
	SeverityLow
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

var severityNames = [...]string{"unknown", "info", "low", "medium", "high", "critical"}

func (s Severity) String() string {
	if s < 0 || int(s) >= len(severityNames) {
		return fmt.Sprintf("severity(%d)", int(s))
	}
	return severityNames[s]
}

func ParseSeverity(s string) (Severity, error) {
	for i, n := range severityNames {
		if n == s {
			return Severity(i), nil
		}
	}
	return SeverityUnknown, fmt.Errorf("%w: severity %q", ErrInvalid, s)
}

type VerdictStatus string

const (
	VerdictPass VerdictStatus = "pass"
	VerdictWarn VerdictStatus = "warn"
	VerdictFail VerdictStatus = "fail"
	// VerdictError means the scanner could not run; policy must never treat it as pass.
	VerdictError VerdictStatus = "error"
)

type Finding struct {
	ID          string // advisory/rule id: "CVE-...", "GHSA-...", "npm-install-script"
	Severity    Severity
	Title       string
	Description string
	Location    string // file / layer / nested package inside the artifact
	FixedIn     string
	URL         string
}

// ScanVerdict is one scan result. The scan worker signs it (ADR 0006): the
// signature covers the RFC 8785 JCS of every field except Signature, bound to
// VersionID and Digest so it cannot be replayed onto another version.
// Times are truncated to microseconds before signing (Postgres precision).
type ScanVerdict struct {
	VersionID  ID
	Digest     Digest // pinned version digest the scan ran against
	Scanner    string
	Status     VerdictStatus
	Findings   []Finding // order is signed; storage must preserve it
	Summary    string
	StartedAt  time.Time
	FinishedAt time.Time
	KeyID      string // identifies the scan worker's Ed25519 public key
	SignedAt   time.Time
	Signature  []byte // Ed25519; nil = unsigned, which policy must treat as VerdictError
}

func (v ScanVerdict) MaxSeverity() Severity {
	m := SeverityUnknown
	for _, f := range v.Findings {
		m = max(m, f.Severity)
	}
	return m
}

// AuditEvent is one entry of the hash-chained audit log. Seq, PrevHash and Hash
// are assigned by AuditLog.Append; callers fill the rest.
// Hash = SHA-256(PrevHash || JCS(event without prev_hash and hash)), JCS = RFC 8785 (ADR 0005).
type AuditEvent struct {
	Seq      int64
	At       time.Time
	Actor    string // Principal.Subject
	Action   string // dotted verb: "request.create", "version.approve", "blob.digest_mismatch"
	Subject  string // "version:npm:lodash@4.17.21", "request:42"
	Data     map[string]any
	PrevHash []byte
	Hash     []byte
}
