package core

import (
	"context"
	"io"
	"net/http"
	"time"
)

// Zone is the blob prefix: quarantine/ until approved, approved/ after.
type Zone string

const (
	ZoneQuarantine Zone = "quarantine"
	ZoneApproved   Zone = "approved"
)

type BlobInfo struct {
	Digest Digest
	Size   int64
	Zone   Zone
}

// BlobStore is content-addressed: keys are "<zone>/<algo>/<hex>".
type BlobStore interface {
	// Put streams r into quarantine, computing the digest while writing. If want
	// is non-empty and the computed digest differs, nothing is stored and
	// ErrDigestMismatch is returned. Putting an existing digest is a no-op.
	Put(ctx context.Context, want Digest, r io.Reader) (BlobInfo, error)
	Get(ctx context.Context, zone Zone, d Digest) (io.ReadCloser, BlobInfo, error)
	// Stat looks in approved first, then quarantine. ErrNotFound if in neither.
	Stat(ctx context.Context, d Digest) (BlobInfo, error)
	// Promote copies quarantine -> approved and is idempotent. The quarantine copy
	// is kept for rescans; only blob GC (internal/blobgc) removes unreferenced copies.
	Promote(ctx context.Context, d Digest) error
	// PresignGet returns a time-limited URL for an approved blob only.
	PresignGet(ctx context.Context, d Digest, ttl time.Duration) (string, error)
	// Delete removes one zone's copy; deleting a missing blob is not an error.
	Delete(ctx context.Context, zone Zone, d Digest) error
}

type Page struct {
	Limit  int
	Cursor string // opaque; empty = first page
}

type PackageFilter struct {
	Format Format // empty = all
	Query  string // substring on name
	Page   Page
}

type VersionFilter struct {
	PackageID ID
	States    []VersionState // empty = all
	Feed      string         // non-empty = only versions with an active approval in this feed
	// ExcludeChildren hides OCI manifests listed in an index that were never requested themselves.
	ExcludeChildren bool
	Page            Page
}

type RequestFilter struct {
	Requester string // Principal.Subject
	Statuses  []RequestStatus
	Page      Page
}

type PullRecord struct {
	At        time.Time
	Feed      string
	VersionID ID
	Digest    Digest
	Client    string // Principal.Subject, or empty for anonymous
	// ClientDisplay is Principal.Display: a GitLab project path for CI job tokens, a person's name for users.
	ClientDisplay string
	Served        bool // false = refused (not approved)
}

// PullSummary is the most recent served pull of a version.
type PullSummary struct {
	At        time.Time
	Principal string // PullRecord.Client; empty for anonymous
	Feed      string
}

// BlockedRecord is one "not approved" response from a format adapter.
type BlockedRecord struct {
	At      time.Time
	Feed    string
	Ref     PackageRef
	Version string // as the client asked for it; may be empty for metadata requests
	Client  string // Principal.Subject, or empty for anonymous
	// WouldBlock marks a shadow-mode feed serving a version that enforce mode would refuse.
	WouldBlock bool
	CIProject  string // CI project path from the job token; empty outside CI
	CIPipeline string
}

type BlockedFilter struct {
	Feed       string    // empty = all feeds
	Since      time.Time // zero = all time
	Limit      int
	WouldBlock bool // true = only shadow-mode records
}

// BlockedStat aggregates BlockedRecords per feed and package version, most blocked first.
type BlockedStat struct {
	Feed       string
	Ref        PackageRef
	Version    string
	Count      int64
	Principals int64 // distinct non-empty clients
	FirstAt    time.Time
	LastAt     time.Time
	WouldBlock bool
	Projects   []string // distinct CI projects, sorted
	Pipelines  []string // distinct CI pipelines, sorted
}

// ScanFilter selects recent scan runs, newest first.
type ScanFilter struct {
	Statuses []VerdictStatus // empty = all
	Since    time.Time       // zero = all time
	Limit    int
}

// ScanSummary is one scan run without its findings.
type ScanSummary struct {
	VersionID   ID
	Key         VersionKey
	Scanner     string
	Status      VerdictStatus
	Summary     string
	Findings    int
	MaxSeverity Severity
	FinishedAt  time.Time
}

// AuditFilter selects audit events, newest first; zero fields do not filter.
type AuditFilter struct {
	Action    string
	Actor     string
	VersionID ID // events whose subject is this version
	RequestID ID // events whose subject is this request
	From, To  time.Time
	Page      Page
	// Oldest lists in ascending seq order (the cursor continues after the last event); default newest first.
	Oldest bool
}

// TransitionInput carries the expected current state so concurrent
// transitions fail with ErrConflict instead of racing.
type TransitionInput struct {
	VersionID ID
	From, To  VersionState
	Actor     Principal
	Reason    string
}

// Catalog is the PostgreSQL-backed metadata store. Every mutating method that
// matters for compliance also appends an AuditEvent in the same transaction.
type Catalog interface {
	UpsertPackage(ctx context.Context, ref PackageRef, upstream string) (Package, error)
	GetPackage(ctx context.Context, ref PackageRef) (Package, error)
	SearchPackages(ctx context.Context, f PackageFilter) ([]Package, string, error)

	// DiscoverVersion records a version seen upstream (StateDiscovered); idempotent.
	DiscoverVersion(ctx context.Context, v Version) (Version, error)
	GetVersion(ctx context.Context, k VersionKey) (Version, error)
	GetVersionByID(ctx context.Context, id ID) (Version, error)
	ListVersions(ctx context.Context, f VersionFilter) ([]Version, string, error)
	// PinDigest sets the version digest if unset; returns ErrDigestMismatch if a different one is pinned.
	PinDigest(ctx context.Context, versionID ID, d Digest, size int64) error
	// PinFile is PinDigest from the version's primary file; the version.pin audit
	// event also records f.Path and f.URL.
	PinFile(ctx context.Context, versionID ID, f VersionFile) error
	// PutFiles records newly added files in one version.files audit event (path, url, digest).
	PutFiles(ctx context.Context, versionID ID, files []VersionFile) error
	ListFiles(ctx context.Context, versionID ID) ([]VersionFile, error)
	// DigestReferenced reports whether any version pins d or lists it as a file or provenance material.
	DigestReferenced(ctx context.Context, d Digest) (bool, error)
	// SetAlias also records the observation in the alias history.
	SetAlias(ctx context.Context, a VersionAlias) error
	ResolveAlias(ctx context.Context, packageID ID, alias string) (Version, error)
	// ListAliases returns the current aliases (OCI tags, npm dist-tags) of a package, ordered by alias.
	ListAliases(ctx context.Context, packageID ID) ([]VersionAlias, error)
	// AliasHistory lists every alias -> version observation of a package, newest first;
	// alias "" = all aliases.
	AliasHistory(ctx context.Context, packageID ID, alias string) ([]AliasObservation, error)
	Transition(ctx context.Context, in TransitionInput) (Version, error)

	ListFeeds(ctx context.Context) ([]Feed, error)
	GetFeed(ctx context.Context, name string) (Feed, error)
	ApproveInFeed(ctx context.Context, a FeedApproval) error
	RevokeInFeed(ctx context.Context, feedID, versionID ID, at time.Time) error
	// FeedApprovals lists every feed approval row of a version, revoked ones included, by feed id.
	FeedApprovals(ctx context.Context, versionID ID) ([]FeedApproval, error)
	// ApprovedVersions returns the versions of a package servable in a feed at now;
	// format adapters filter upstream metadata with this set.
	ApprovedVersions(ctx context.Context, feed string, packageID ID, now time.Time) ([]Version, error)
	// IsServable answers the hot-path blob question: is any version owning this
	// digest approved in feed at now?
	IsServable(ctx context.Context, feed string, d Digest, now time.Time) (bool, error)
	// ExpireApprovals transitions Approved versions whose global ExpiresAt has
	// passed to Expired (removing them from every feed) and returns their ids.
	ExpireApprovals(ctx context.Context, now time.Time) ([]ID, error)
	// Promote approves an Approved version into feed d.Feeds[0] from d.SourceFeed,
	// which must be the target's PromotesFrom and hold an active approval
	// (ErrNotApproved otherwise). Records a DecisionPromotion and audit event in
	// one transaction; no scan, no review. Resets the global ExpiresAt to now + the
	// target feed's default expiry, never past the expires_at of the requests that approved
	// the version (ADR 0007, F09). Callers gate it (approver rights, target-feed policy).
	Promote(ctx context.Context, d Decision) (Decision, error)

	CreateRequest(ctx context.Context, r Request) (Request, error)
	GetRequest(ctx context.Context, id ID) (Request, error)
	GetRequestByItem(ctx context.Context, itemID ID) (Request, error)
	ListRequests(ctx context.Context, f RequestFilter) ([]Request, string, error)
	SetRequestStatus(ctx context.Context, id ID, s RequestStatus) error
	SetItemOutcome(ctx context.Context, itemID ID, o Outcome) error
	AddComment(ctx context.Context, c Comment) (Comment, error)
	ListComments(ctx context.Context, requestID ID) ([]Comment, error)
	// RecordDecision returns ErrSelfApproval when Decider is the requester.
	RecordDecision(ctx context.Context, d Decision) (Decision, error)
	ListDecisions(ctx context.Context, versionID ID) ([]Decision, error)

	SaveScan(ctx context.Context, versionID ID, v ScanVerdict) error
	ListScans(ctx context.Context, versionID ID) ([]ScanVerdict, error)

	LogPull(ctx context.Context, p PullRecord) error
	// LastPulled returns the latest served pull per version; versions never pulled are absent.
	LastPulled(ctx context.Context, versionIDs []ID) (map[ID]PullSummary, error)
	// LogBlocked records a "not approved" response; adapters call it on refusal.
	LogBlocked(ctx context.Context, b BlockedRecord) error
	MostBlocked(ctx context.Context, f BlockedFilter) ([]BlockedStat, error)
	ListAuditEvents(ctx context.Context, f AuditFilter) ([]AuditEvent, string, error)
	// ExpiringVersions lists approved versions whose global expiry is before `before`, soonest first;
	// feed non-empty = only versions active there.
	ExpiringVersions(ctx context.Context, feed string, before time.Time, limit int) ([]Version, error)
	RecentScans(ctx context.Context, f ScanFilter) ([]ScanSummary, error)
}

type OutcomeKind string

const (
	OutcomeAutoApprove OutcomeKind = "auto_approve"
	OutcomeNeedsReview OutcomeKind = "needs_review"
	OutcomeReject      OutcomeKind = "reject"
	OutcomeHold        OutcomeKind = "hold"
)

type Outcome struct {
	Kind OutcomeKind
	// Until is set for Hold (e.g. publish time + release-age gate); re-evaluate then.
	Until *time.Time
	// ExpiresAt is the approval expiry the policy assigns on AutoApprove.
	ExpiresAt *time.Time
	Reasons   []string // human-readable rule hits
	RuleIDs   []string
}

type PolicyInput struct {
	Version Version
	Feed    Feed
	// Requester.Groups are the groups the requester held when filing the request.
	Requester Principal
	// RequestKind and RequestedAt describe the request under evaluation; zero for promotions.
	RequestKind RequestKind
	RequestedAt time.Time
	Scans       []ScanVerdict
	Now         time.Time
	// Approved maps feed name -> versions of Version's package currently approved
	// there (Catalog.ApprovedVersions); bump rules compare against Approved[Feed.Name].
	// A missing key means the caller did not look and the engine uses its own source.
	Approved map[string][]Version
	// HumanRejection is set when the latest decision a person took on Version rejects it (core.HumanRejection);
	// policy then never auto-approves it.
	HumanRejection *Decision
}

// PolicyEngine is pure: no I/O beyond its loaded rules, so it is trivially testable.
type PolicyEngine interface {
	Evaluate(ctx context.Context, in PolicyInput) (Outcome, error)
}

// Artifact is what a scanner sees: the pinned files of one version, readable
// from quarantine. Scanners receive no gateway or upstream credentials.
type Artifact struct {
	Version Version
	Files   []VersionFile
	Open    func(ctx context.Context, f VersionFile) (io.ReadCloser, error)
}

type Scanner interface {
	Name() string
	Applies(f Format) bool
	// Scan returns a verdict; an infrastructure failure is a VerdictError, not a Go error,
	// unless ctx is cancelled.
	Scan(ctx context.Context, a Artifact) (ScanVerdict, error)
}

// UpstreamVersion is what an adapter learned about a version from upstream.
type UpstreamVersion struct {
	Name        string
	PublishedAt *time.Time
	Files       []VersionFile // Digest may be empty if upstream does not publish one
	Aliases     []string
}

// FeedView is the per-request context the gateway hands a FormatAdapter.
type FeedView struct {
	Feed     Feed
	Caller   Principal
	Approved func(ctx context.Context, packageID ID) ([]Version, error)
}

// FormatAdapter implements one client protocol. Adapters never decide
// approval themselves: they ask FeedView/Catalog and render.
type FormatAdapter interface {
	Format() Format
	// Mount registers protocol routes under the per-feed prefix "/{feed}/{format}/",
	// or "/v2/{feed}/..." for OCI (ADR 0009); the feed name is read from the path.
	// Adapters are constructed with AdapterDeps.
	Mount(r Router)
	// FetchUpstream resolves a version and streams its files into the BlobStore
	// (quarantine), verifying publisher checksums/signatures where the format has them.
	FetchUpstream(ctx context.Context, k VersionKey) (UpstreamVersion, error)
	// FilterMetadata rewrites raw upstream metadata of feed so only approved versions remain.
	FilterMetadata(ctx context.Context, feed string, ref PackageRef, upstream []byte, approved []Version) ([]byte, error)
	// NotFound writes the format's native not-found response plus the
	// X-Yardlock-Request-URL header pointing at requestURL.
	NotFound(w http.ResponseWriter, r *http.Request, k VersionKey, requestURL string)
}

// Router is satisfied by chi.Router and *http.ServeMux.
type Router interface {
	Handle(pattern string, h http.Handler)
}

// AdapterDeps is everything an adapter's handlers may use.
type AdapterDeps struct {
	Catalog Catalog
	Blobs   BlobStore
	Queue   Queue
	Audit   AuditLog
	// RequestURL builds the UI link for requesting k in feed.
	RequestURL func(feed string, k VersionKey) string
	Now        func() time.Time
}

type JobKind string

const (
	JobFetch       JobKind = "fetch"    // pull bytes from upstream into quarantine
	JobScan        JobKind = "scan"     // run one scanner on a version
	JobEvaluate    JobKind = "evaluate" // run policy for a request item
	JobPromote     JobKind = "promote"  // copy blobs quarantine -> approved
	JobExpire      JobKind = "expire"   // periodic approval expiry
	JobNotify      JobKind = "notify"
	JobRecheckHold JobKind = "recheck_hold" // re-evaluate after Outcome.Until
	// JobFeedPromote runs auto feed promotion (ADR 0007); unrelated to JobPromote's blob zones.
	JobFeedPromote JobKind = "feed_promote"
	// JobAdvisoryRecheck enqueues the nightly re-scan of approved versions.
	JobAdvisoryRecheck JobKind = "advisory_recheck"
	// JobBlobGC deletes blobs no live version references.
	JobBlobGC JobKind = "blob_gc"
	// JobRenewal files renewal requests for approvals about to expire.
	JobRenewal JobKind = "renewal"
)

type Job struct {
	Kind          JobKind
	VersionID     ID
	RequestItemID ID
	Scanner       string // JobScan only
	Notification  *Notification
}

type EnqueueOpts struct {
	RunAt     *time.Time
	UniqueKey string // dedupe identical pending jobs
}

// Queue is backed by River on PostgreSQL. EnqueueTx must join the caller's
// transaction so state change + job are atomic; tx is the pgx.Tx as any to keep
// core free of driver imports.
type Queue interface {
	Enqueue(ctx context.Context, j Job, o EnqueueOpts) error
	EnqueueTx(ctx context.Context, tx any, j Job, o EnqueueOpts) error
}

type AuditLog interface {
	Append(ctx context.Context, e AuditEvent) (AuditEvent, error)
	// Verify recomputes the chain over [fromSeq, toSeq] (toSeq 0 = head) and
	// returns the first bad Seq wrapped in ErrAuditChainBroken.
	Verify(ctx context.Context, fromSeq, toSeq int64) error
	Export(ctx context.Context, fromSeq, toSeq int64, w io.Writer) error
}

type NotificationKind string

const (
	NotifyRequestCreated  NotificationKind = "request.created"
	NotifyBreakGlass      NotificationKind = "request.break_glass"
	NotifyNeedsReview     NotificationKind = "request.needs_review"
	NotifyDecided         NotificationKind = "request.decided"
	NotifyDigestMismatch  NotificationKind = "blob.digest_mismatch"
	NotifyApprovalExpired NotificationKind = "approval.expired"
	NotifyRevoked         NotificationKind = "version.revoked"
	// NotifyFetchRejected reports a request item rejected because upstream verification failed.
	NotifyFetchRejected NotificationKind = "version.fetch_rejected"
	// NotifyItemRefused reports a request item the pipeline closed because its version is revoked.
	NotifyItemRefused NotificationKind = "request.item_refused"
)

type Notification struct {
	Kind      NotificationKind
	Subject   string
	Body      string
	URL       string
	RequestID ID
	VersionID ID
}

type Notifier interface {
	Notify(ctx context.Context, n Notification) error
}

// Authenticator resolves the caller of an HTTP request (T14).
type Authenticator interface {
	Authenticate(r *http.Request) (Principal, error)
}
