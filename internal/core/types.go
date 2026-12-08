// Package core holds the domain types and interfaces shared by every Yardlock component.
package core

import (
	"fmt"
	"time"
)

type Format string

const (
	FormatTerraform Format = "terraform"
	FormatNPM       Format = "npm"
	FormatOCI       Format = "oci"
	FormatRaw       Format = "raw"
)

func (f Format) Valid() bool {
	switch f {
	case FormatTerraform, FormatNPM, FormatOCI, FormatRaw:
		return true
	}
	return false
}

// PackageRef identifies a package independent of version. Name is the format's
// canonical name: "hashicorp/aws", "lodash", "@scope/pkg", "docker.io/library/alpine",
// or the normalised URL for raw.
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
}

// VersionFile is one blob belonging to a version (tarball, provider zip,
// OCI layer/config, raw binary). Each is pinned and promoted independently.
type VersionFile struct {
	VersionID ID
	Path      string // format-specific, e.g. "terraform-provider-aws_6.0.0_linux_amd64.zip"
	Digest    Digest
	Size      int64
	MediaType string
}

type VersionAlias struct {
	PackageID ID
	Alias     string // e.g. OCI tag "3.20", npm dist-tag "latest"
	VersionID ID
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
	// DefaultApprovalTTL is how long an approval lasts; zero means no expiry.
	DefaultApprovalTTL time.Duration
	CreatedAt          time.Time
}

// FeedApproval makes an Approved version visible in one feed. A feed serves a
// version only if Version.State == StateApproved and its FeedApproval is Active.
type FeedApproval struct {
	FeedID     ID
	VersionID  ID
	DecisionID ID
	ApprovedAt time.Time
	ExpiresAt  *time.Time
	RevokedAt  *time.Time
}

func (a FeedApproval) Active(now time.Time) bool {
	if a.RevokedAt != nil {
		return false
	}
	return a.ExpiresAt == nil || now.Before(*a.ExpiresAt)
}

// Principal is an authenticated caller (person via OIDC, pipeline via CI JWT, or API token).
type Principal struct {
	Subject string // stable unique id, e.g. "oidc:alice@example.com", "gitlab:project/123"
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

type RequestStatus string

const (
	RequestOpen      RequestStatus = "open"
	RequestScanning  RequestStatus = "scanning"
	RequestReview    RequestStatus = "needs_review"
	RequestDecided   RequestStatus = "decided"
	RequestCancelled RequestStatus = "cancelled"
)

// Request asks for one version or a batch to be approved into Feeds. All items
// share the same target feeds; a mixed-feed batch is two requests.
type Request struct {
	ID        ID
	Requester Principal
	Reason    string
	Feeds     []string
	Items     []RequestItem
	Status    RequestStatus
	CreatedAt time.Time
	UpdatedAt time.Time
}

type RequestItem struct {
	ID        ID
	RequestID ID
	VersionID ID
	Key       VersionKey
	Outcome   *Outcome // latest policy outcome; nil until evaluated
}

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
)

// Decision records who decided what on one request item. Decider.Subject must
// differ from the request's Requester.Subject (ErrSelfApproval); the DB cannot
// enforce this cheaply, so the approval flow (T31) must.
type Decision struct {
	ID            ID
	RequestItemID ID
	VersionID     ID
	Kind          DecisionKind
	Decider       Principal
	Feeds         []string
	Reason        string
	ExpiresAt     *time.Time
	DecidedAt     time.Time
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

type ScanVerdict struct {
	Scanner    string
	Status     VerdictStatus
	Findings   []Finding
	Summary    string
	StartedAt  time.Time
	FinishedAt time.Time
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
// Hash = SHA-256(PrevHash || canonical JSON of {seq, at, actor, action, subject, data}).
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
