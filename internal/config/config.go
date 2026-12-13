// Package config loads server configuration from YARDLOCK_* environment variables.
package config

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/check"
	"github.com/BlackWebWolf/yardlock/internal/check/builtin"
	"github.com/BlackWebWolf/yardlock/internal/feedconfig"
	"github.com/BlackWebWolf/yardlock/internal/formats/blocked"
)

type Config struct {
	ListenAddr  string
	MetricsAddr string
	// DatabaseDSN is the fallback for every role without its own DSN (single-role and dev installs).
	DatabaseDSN string
	// Per-role DSNs (B1/B5): migrate owns the schema; gateway, jobs, scan and audit are restricted
	// roles that `yardlock migrate` creates and grants (DatabaseRoles).
	DatabaseDSNMigrate string
	DatabaseDSNGateway string
	DatabaseDSNJobs    string
	DatabaseDSNScan    string
	DatabaseDSNAudit   string
	DatabaseRoles      DatabaseRoles
	// DatabaseManageRoles makes `yardlock migrate` create and grant DatabaseRoles (default true).
	DatabaseManageRoles bool
	LogLevel            slog.Level

	// BlobBackend is "s3" or "fs"; there is no default so a missing setting cannot silently pick one.
	BlobBackend string
	BlobFSRoot  string
	S3Bucket    string
	S3Endpoint  string
	S3Region    string
	S3PathStyle bool

	OIDCIssuer       string
	OIDCClientID     string
	OIDCClientSecret string
	OIDCGroupsClaim  string
	CIJWTIssuer      string
	CIJWTAudience    string
	CIJWTNamespaces  []string
	// CIJWTGroups are granted to every verified pipeline principal.
	CIJWTGroups []string
	// GitHub Actions OIDC; enabled by GitHubOIDCAudience. GitHubOIDCIssuer defaults to github.com's.
	GitHubOIDCIssuer                string
	GitHubOIDCAudience              string
	GitHubOIDCRepositories          []string
	GitHubOIDCGroups                []string
	GitHubOIDCProtectedRefs         []string
	GitHubOIDCProtectedEnvironments []string
	// GitHubOIDCActorEmails maps GitHub logins to the email their account signs in with (four-eyes).
	GitHubOIDCActorEmails map[string]string
	// ProtectedRefFeeds are the feeds a pipeline may only promote into (or file seed/break_glass requests for) from a
	// protected ref (F05). Default staging and prod; "none" = no feed.
	ProtectedRefFeeds []string
	// RevokerGroups may revoke a version in any feed without being approvers (F23).
	RevokerGroups []string
	// PublicURL is the externally visible origin (scheme://host[:port]); it anchors the OIDC redirect URI and the CSRF origin check.
	PublicURL string
	// SessionKey signs sessions; SessionKeysPrevious still verify them during rotation.
	SessionKey          []byte
	SessionKeysPrevious [][]byte
	// SessionTTL is the absolute session lifetime; SessionIdleTimeout ends idle sessions;
	// SessionGroupRecheck is how often groups are re-read from the IdP.
	SessionTTL          time.Duration
	SessionIdleTimeout  time.Duration
	SessionGroupRecheck time.Duration
	// OIDCScopes default to openid, profile, email, offline_access.
	OIDCScopes []string
	// AuthProviders are the UI sign-in options: `default` from the OIDC_* variables plus AuthProvidersFile.
	AuthProviders     []AuthProvider
	AuthProvidersFile string
	// SkippedAuthProviders are file providers left out for a missing or empty client secret; still validated.
	SkippedAuthProviders []SkippedAuthProvider
	// AdminGroups may end any user's sessions and assign groups, admin groups included.
	AdminGroups []string
	// MemberGroups grant nothing beyond signing in, reading and requesting: the basic access a provider with
	// require_group needs. Listed so admins can assign them.
	MemberGroups []string
	// TrustedProxies are the proxies (CIDRs) whose X-Forwarded-For names the client for per-IP sign-in limits.
	TrustedProxies  []netip.Prefix
	ShutdownTimeout time.Duration
	RequestTimeout  time.Duration
	// APITokensFile lists hashed static API tokens (JSON); the store is in memory.
	APITokensFile string
	// APITokenMaxTTL caps the lifetime of personal API tokens; APITokenMaxActive caps a user's live tokens.
	APITokenMaxTTL    time.Duration
	APITokenMaxActive int
	// AuditGroups may read the audit log through the API; empty = the API default.
	AuditGroups []string

	WebDir             string
	PolicyFile         string
	PolicyPollInterval time.Duration
	NotifySinksFile    string

	Formats           []string
	TerraformHostname string
	TerraformUpstream string
	NPMUpstream       string
	NPMKeysFile       string
	NPMAllowUnsigned  bool
	// OCITokenKey signs registry bearer tokens; required for the OCI adapter unless OCIAnonymousPull.
	OCITokenKey      []byte
	OCIAnonymousPull bool
	// OCIAnonymousPullCIDRs get anonymous pull tokens bound to their network (cluster nodes); OCIAnonymousPullFeeds
	// limits anonymous pulls of either kind to these feeds (empty = all).
	OCIAnonymousPullCIDRs []netip.Prefix
	OCIAnonymousPullFeeds []string
	OCIEndpoints          map[string]string
	OCIPlatforms          []string
	// OCIPresignTTL > 0 redirects OCI blob GETs to presigned S3 URLs valid this long; clients must reach S3.
	OCIPresignTTL time.Duration
	// BlobDownloads is "redirect" (presigned store URLs where the backend supports them) or "stream" (every
	// download passes through the gateway; clients never reach the store).
	BlobDownloads string
	// OCIDefaultFeed serves OCI names whose first element is not a feed (Docker registry-mirror use).
	OCIDefaultFeed   string
	RawArtifactsFile string
	GoUpstream       string
	// GoSumDB is the checksum database every Go module version is verified against: "<verifier key> [<url>]".
	GoSumDB string
	// TerraformModuleUpstream is the module registry modules are fetched from.
	TerraformModuleUpstream string
	// TerraformModuleURLKey signs the archive URLs the module registry hands to clients; nil = a key per process.
	TerraformModuleURLKey []byte
	// TerraformModuleDefaultFeed is advertised at /.well-known/terraform.json; empty = no discovery document.
	TerraformModuleDefaultFeed string
	// HelmRepositories maps a repository alias to an upstream Helm chart repository URL.
	HelmRepositories map[string]string
	// HelmKeyringFile is a PGP public keyring; when set, chart .prov files must verify against it.
	HelmKeyringFile string
	// FeedModes sets blocked.Shadow or blocked.Enforce per feed; feeds not listed enforce.
	FeedModes map[string]blocked.Mode
	// AllowShadowProtected lets ProtectedRefFeeds run in shadow mode.
	AllowShadowProtected bool
	// FeedsFile declares every feed (approver groups, TTLs, promotion, mode, protected ref); Feeds is its
	// parsed content, nil without a file. Its mode and require_protected_ref settings are merged into
	// FeedModes and ProtectedRefFeeds and must agree with those variables when both are set.
	FeedsFile string
	Feeds     *feedconfig.File

	// UpstreamAllowCIDRs re-permit private ranges for internal mirrors; UpstreamDenyCIDRs add refused
	// ranges (cluster service CIDRs); UpstreamAllowHTTPHosts may be fetched over plain http.
	UpstreamAllowCIDRs     []string
	UpstreamDenyCIDRs      []string
	UpstreamAllowHTTPHosts []string

	// ScanKey is the hex Ed25519 seed the scan worker signs verdicts with. ScanKeyFromFile records the
	// _FILE form, which leaves the key readable to the checks the worker runs.
	ScanKey         string
	ScanKeyFromFile bool
	// ScanAllowPrivilegedDB lets the scan worker start with a role that can write approvals (dev only).
	ScanAllowPrivilegedDB bool
	// ScanTrustedKeys are hex Ed25519 public keys whose verdicts the gateway trusts.
	ScanTrustedKeys []string
	Scanners        []string
	ScanTimeout     time.Duration
	// ScanConcurrency is the total of parallel scans per worker; ScanLargeConcurrency of them serve the
	// large lane, the rest (at least one) the default lane.
	ScanConcurrency      int
	ScanLargeConcurrency int
	// Scans of versions at least ScanLargeMinSize bytes, or of ScanLargeFormats, go to the large lane.
	ScanLargeMinSize int64
	ScanLargeFormats []string
	// ChecksFile declares external checks (YAML); Checks is the built-in registry plus those.
	ChecksFile string
	Checks     *check.Registry
	// CheckSettings holds the configured value of every setting the registered checks declare (key without prefix).
	CheckSettings map[string]string
	ExpireEvery   time.Duration
	PromoteEvery  time.Duration
	RecheckHour   int
	// RecheckInterval is the re-scan cadence of approved versions, anchored at RecheckHour (UTC).
	RecheckInterval time.Duration
	// RenewalWindow: approvals expiring within it are filed as renewal requests every RenewalEvery; 0 = off.
	RenewalWindow time.Duration
	RenewalEvery  time.Duration
	// BlobGC enables the blob_gc job in the jobs role: quarantine blobs that no live version references are
	// deleted after BlobGCGrace; BlobGCRetention > 0 also deletes approved copies of versions that are all
	// rejected, expired or revoked for that long.
	BlobGC          bool
	BlobGCEvery     time.Duration
	BlobGCGrace     time.Duration
	BlobGCRetention time.Duration
	// EvaluatePollInterval is how often the jobs worker looks for stored verdicts to evaluate.
	EvaluatePollInterval time.Duration
	FeedWatchInterval    time.Duration

	// Audit anchoring (ADR 0005 addendum): `yardlock audit anchor` signs the chain head with
	// AuditAnchorKeyFile and writes it under audit-anchors/ in AuditAnchorBucket (default S3Bucket).
	AuditAnchorKeyFile     string
	AuditAnchorTrustedKeys []string
	AuditAnchorBucket      string
	// AuditAnchorRetention sets an S3 Object Lock (compliance) retention on each anchor; 0 = bucket default.
	AuditAnchorRetention time.Duration
}

// DatabaseRoles are the PostgreSQL role names of the restricted runtime roles.
type DatabaseRoles struct {
	Gateway, Jobs, Scan, Audit string
}

const prefix = "YARDLOCK_"

// Role selects the per-command requirements checked by Require.
type Role string

const (
	RoleServe   Role = "serve"
	RoleMigrate Role = "migrate"
	RoleScan    Role = "scan"
	RoleJobs    Role = "jobs"
	// RoleAudit is `yardlock audit verify|anchor`: read-only access to audit_events.
	RoleAudit Role = "audit"
)

var roleNameRe = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

var AllFormats = []string{"terraform", "npm", "oci", "raw", "go", "terraform-module", "helm"}

// DefaultFormats are enabled when FORMATS is unset: the formats of 0.1, so an upgrade needs no new
// required_scanners entries. go, terraform-module and helm are enabled by listing them.
var DefaultFormats = []string{"terraform", "npm", "oci", "raw"}

// Registry is the check registry: built-in checks plus CHECKS_FILE.
func (c Config) Registry() *check.Registry {
	if c.Checks != nil {
		return c.Checks
	}
	return builtin.Registry()
}

// Setting returns the configured value of a check setting ("" = the check's default).
func (c Config) Setting(key string) string { return c.CheckSettings[key] }

type loader struct {
	getenv   func(string) string
	readFile func(string) ([]byte, error)
	errs     []error
	keys     []string
}

func (l *loader) raw(key string) string {
	l.keys = append(l.keys, prefix+key)
	return strings.TrimSpace(l.getenv(prefix + key))
}

func (l *loader) str(key, def string) string {
	if v := l.raw(key); v != "" {
		return v
	}
	return def
}

func (l *loader) errorf(format string, a ...any) { l.errs = append(l.errs, fmt.Errorf(format, a...)) }

// secret reads KEY or the file named by KEY_FILE; setting both is an error.
func (l *loader) secret(key string) string {
	v, file := l.raw(key), l.raw(key+"_FILE")
	if file == "" {
		return v
	}
	if v != "" {
		l.errorf("%s%s and %s%s_FILE are mutually exclusive", prefix, key, prefix, key)
		return ""
	}
	b, err := l.readFile(file)
	if err != nil {
		l.errorf("%s%s_FILE: %v", prefix, key, err)
		return ""
	}
	return strings.TrimSpace(string(b))
}

func (l *loader) dur(key string, def time.Duration) time.Duration {
	s := l.raw(key)
	if s == "" {
		return def
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		l.errorf("%s%s: invalid duration %q", prefix, key, s)
		return def
	}
	return d
}

func (l *loader) boolean(key string) bool {
	s := l.raw(key)
	if s == "" {
		return false
	}
	b, err := strconv.ParseBool(s)
	if err != nil {
		l.errorf("%s%s: invalid boolean %q", prefix, key, s)
	}
	return b
}

func (l *loader) integer(key string, def, lo, hi int) int {
	s := l.raw(key)
	if s == "" {
		return def
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < lo || n > hi {
		l.errorf("%s%s: must be an integer in [%d, %d], got %q", prefix, key, lo, hi, s)
		return def
	}
	return n
}

// prefixes parses a list of CIDRs or single addresses.
func (l *loader) prefixes(key string) []netip.Prefix {
	var out []netip.Prefix
	for _, v := range list(l.str(key, "")) {
		pfx, err := netip.ParsePrefix(v)
		if err != nil {
			if a, aerr := netip.ParseAddr(v); aerr == nil {
				pfx, err = a.Prefix(a.BitLen())
			}
		}
		if err != nil {
			l.errorf("%s%s: %q is not a CIDR or address", prefix, key, v)
			continue
		}
		out = append(out, pfx.Masked())
	}
	return out
}

// size parses bytes, optionally with a Ki, Mi or Gi suffix (a trailing B is allowed).
func (l *loader) size(key string, def int64) int64 {
	s := l.raw(key)
	if s == "" {
		return def
	}
	num, mult := strings.TrimSuffix(s, "B"), int64(1)
	for suf, m := range map[string]int64{"Ki": 1 << 10, "Mi": 1 << 20, "Gi": 1 << 30} {
		if n, ok := strings.CutSuffix(num, suf); ok {
			num, mult = n, m
			break
		}
	}
	n, err := strconv.ParseInt(num, 10, 64)
	if err != nil || n < 0 || n > (1<<62)/mult {
		l.errorf("%s%s: invalid size %q (bytes, or with Ki, Mi, Gi)", prefix, key, s)
		return def
	}
	return n * mult
}

func (l *loader) boolDefault(key string, def bool) bool {
	if l.raw(key) == "" {
		return def
	}
	return l.boolean(key)
}

// durOrOff is dur where "0" turns the feature off.
func (l *loader) durOrOff(key string, def time.Duration) time.Duration {
	if l.raw(key) == "0" {
		return 0
	}
	return l.dur(key, def)
}

func (l *loader) optDur(key string) time.Duration {
	if l.raw(key) == "" {
		return 0
	}
	return l.dur(key, 0)
}

// Load reads configuration using getenv (typically os.Getenv); *_FILE variables are read from disk.
func Load(getenv func(string) string) (Config, error) {
	return load(&loader{getenv: getenv, readFile: os.ReadFile})
}

// EnvVars lists every variable Load reads, *_FILE variants included.
func EnvVars() []string {
	l := &loader{getenv: func(string) string { return "" }, readFile: os.ReadFile}
	_, _ = load(l)
	out := slices.Clone(l.keys)
	sort.Strings(out)
	return slices.Compact(out)
}

func load(l *loader) (Config, error) {
	c := Config{
		ListenAddr:         l.str("LISTEN_ADDR", ":8080"),
		MetricsAddr:        l.str("METRICS_ADDR", ":9090"),
		DatabaseDSN:        l.secret("DATABASE_DSN"),
		DatabaseDSNMigrate: l.secret("DATABASE_DSN_MIGRATE"),
		DatabaseDSNGateway: l.secret("DATABASE_DSN_GATEWAY"),
		DatabaseDSNJobs:    l.secret("DATABASE_DSN_JOBS"),
		DatabaseDSNScan:    l.secret("DATABASE_DSN_SCAN"),
		DatabaseDSNAudit:   l.secret("DATABASE_DSN_AUDIT"),
		DatabaseRoles: DatabaseRoles{
			Gateway: l.str("DATABASE_ROLE_GATEWAY", "yardlock_gateway"),
			Jobs:    l.str("DATABASE_ROLE_JOBS", "yardlock_jobs"),
			Scan:    l.str("DATABASE_ROLE_SCAN", "yardlock_scan"),
			Audit:   l.str("DATABASE_ROLE_AUDIT", "yardlock_audit"),
		},
		DatabaseManageRoles:        l.boolDefault("DATABASE_MANAGE_ROLES", true),
		BlobBackend:                l.str("BLOB_BACKEND", ""),
		BlobFSRoot:                 l.str("BLOB_FS_ROOT", ""),
		S3Bucket:                   l.str("S3_BUCKET", ""),
		S3Endpoint:                 l.str("S3_ENDPOINT", ""),
		S3Region:                   l.str("S3_REGION", "us-east-1"),
		OIDCIssuer:                 l.str("OIDC_ISSUER", ""),
		OIDCClientID:               l.str("OIDC_CLIENT_ID", ""),
		OIDCClientSecret:           l.secret("OIDC_CLIENT_SECRET"),
		OIDCGroupsClaim:            l.str("OIDC_GROUPS_CLAIM", "groups"),
		CIJWTIssuer:                l.str("CI_JWT_ISSUER", ""),
		CIJWTAudience:              l.str("CI_JWT_AUDIENCE", ""),
		CIJWTNamespaces:            list(l.str("CI_JWT_NAMESPACES", "")),
		CIJWTGroups:                list(l.str("CI_JWT_GROUPS", "")),
		ProtectedRefFeeds:          list(l.str("REQUIRE_PROTECTED_REF_FEEDS", "staging,prod")),
		RevokerGroups:              list(l.str("REVOKER_GROUPS", "")),
		PublicURL:                  strings.TrimRight(l.str("PUBLIC_URL", ""), "/"),
		SessionTTL:                 l.dur("SESSION_TTL", 12*time.Hour),
		SessionIdleTimeout:         l.dur("SESSION_IDLE_TIMEOUT", time.Hour),
		SessionGroupRecheck:        l.dur("SESSION_GROUP_RECHECK", 5*time.Minute),
		OIDCScopes:                 list(l.str("OIDC_SCOPES", "")),
		AdminGroups:                list(l.str("ADMIN_GROUPS", "")),
		MemberGroups:               list(l.str("MEMBER_GROUPS", "")),
		ShutdownTimeout:            l.dur("SHUTDOWN_TIMEOUT", 30*time.Second),
		RequestTimeout:             l.dur("REQUEST_TIMEOUT", 60*time.Second),
		APITokensFile:              l.str("API_TOKENS_FILE", ""),
		APITokenMaxTTL:             l.dur("API_TOKEN_MAX_TTL", 8760*time.Hour),
		APITokenMaxActive:          l.integer("API_TOKEN_MAX_ACTIVE", 20, 1, 1000),
		AuditGroups:                list(l.str("AUDIT_GROUPS", "")),
		WebDir:                     l.str("WEB_DIR", ""),
		PolicyFile:                 l.str("POLICY_FILE", ""),
		PolicyPollInterval:         l.dur("POLICY_POLL_INTERVAL", 5*time.Second),
		NotifySinksFile:            l.str("NOTIFY_SINKS_FILE", ""),
		Formats:                    list(l.str("FORMATS", strings.Join(DefaultFormats, ","))),
		TerraformHostname:          l.str("TERRAFORM_HOSTNAME", "registry.terraform.io"),
		TerraformUpstream:          l.str("TERRAFORM_UPSTREAM", "https://registry.terraform.io"),
		NPMUpstream:                l.str("NPM_UPSTREAM", "https://registry.npmjs.org"),
		NPMKeysFile:                l.str("NPM_KEYS_FILE", ""),
		NPMAllowUnsigned:           l.boolean("NPM_ALLOW_UNSIGNED"),
		OCIAnonymousPull:           l.boolean("OCI_ANONYMOUS_PULL"),
		OCIPlatforms:               list(l.str("OCI_PLATFORMS", "")),
		OCIPresignTTL:              l.optDur("OCI_PRESIGN_TTL"),
		BlobDownloads:              l.str("BLOB_DOWNLOADS", "redirect"),
		OCIDefaultFeed:             l.str("OCI_DEFAULT_FEED", ""),
		RawArtifactsFile:           l.str("RAW_ARTIFACTS_FILE", ""),
		GoUpstream:                 l.str("GO_UPSTREAM", "https://proxy.golang.org"),
		GoSumDB:                    l.str("GO_SUMDB", "sum.golang.org+033de0ae+Ac4zctda0e5eza+HJyk9SxEdh+s3Ux18htTTAD8OuAn8 https://sum.golang.org"),
		TerraformModuleUpstream:    l.str("TERRAFORM_MODULE_UPSTREAM", "https://registry.terraform.io"),
		TerraformModuleDefaultFeed: l.str("TERRAFORM_MODULE_DEFAULT_FEED", ""),
		HelmKeyringFile:            l.str("HELM_KEYRING_FILE", ""),
		AllowShadowProtected:       l.boolean("ALLOW_SHADOW_PROTECTED"),
		ScanKey:                    l.secret("SCAN_KEY"),
		ScanKeyFromFile:            strings.TrimSpace(l.getenv(prefix+"SCAN_KEY_FILE")) != "",
		ScanAllowPrivilegedDB:      l.boolean("SCAN_ALLOW_PRIVILEGED_DB"),
		ScanTrustedKeys:            list(l.str("SCAN_TRUSTED_KEYS", "")),
		Scanners:                   list(l.str("SCANNERS", "")),
		ScanTimeout:                l.dur("SCAN_TIMEOUT", 5*time.Minute),
		ScanConcurrency:            l.integer("SCAN_CONCURRENCY", 2, 1, 256),
		ScanLargeConcurrency:       l.integer("SCAN_LARGE_CONCURRENCY", 1, 1, 256),
		ScanLargeMinSize:           l.size("SCAN_LARGE_MIN_SIZE", 64<<20),
		ScanLargeFormats:           list(l.str("SCAN_LARGE_FORMATS", "oci,helm")),
		ChecksFile:                 l.str("CHECKS_FILE", ""),
		ExpireEvery:                l.dur("EXPIRE_EVERY", 5*time.Minute),
		PromoteEvery:               l.dur("PROMOTE_EVERY", 15*time.Minute),
		RecheckHour:                l.integer("RECHECK_HOUR", 2, 0, 23),
		RecheckInterval:            l.dur("RECHECK_INTERVAL", 24*time.Hour),
		RenewalWindow:              l.durOrOff("RENEWAL_WINDOW", 30*24*time.Hour),
		RenewalEvery:               l.dur("RENEWAL_EVERY", time.Hour),
		BlobGC:                     l.boolean("BLOB_GC_ENABLED"),
		BlobGCEvery:                l.dur("BLOB_GC_EVERY", 6*time.Hour),
		BlobGCGrace:                l.dur("BLOB_GC_GRACE", 7*24*time.Hour),
		BlobGCRetention:            l.optDur("BLOB_GC_APPROVED_RETENTION"),
		EvaluatePollInterval:       l.dur("EVALUATE_POLL_INTERVAL", 2*time.Second),
		FeedWatchInterval:          l.dur("FEED_WATCH_INTERVAL", 5*time.Second),
		AuditAnchorKeyFile:         l.str("AUDIT_ANCHOR_KEY_FILE", ""),
		AuditAnchorTrustedKeys:     list(l.str("AUDIT_ANCHOR_TRUSTED_KEYS", "")),
		AuditAnchorBucket:          l.str("AUDIT_ANCHOR_BUCKET", ""),
		AuditAnchorRetention:       l.optDur("AUDIT_ANCHOR_RETENTION"),
	}
	if slices.Equal(c.ProtectedRefFeeds, []string{"none"}) {
		c.ProtectedRefFeeds = nil
	}
	pathStyle := l.raw("S3_PATH_STYLE")
	c.S3PathStyle = c.S3Endpoint != ""
	if pathStyle != "" {
		b, err := strconv.ParseBool(pathStyle)
		if err != nil {
			l.errorf("%sS3_PATH_STYLE: invalid boolean %q", prefix, pathStyle)
		}
		c.S3PathStyle = b
	}
	c.UpstreamAllowCIDRs = list(l.str("UPSTREAM_ALLOW_CIDRS", ""))
	c.UpstreamDenyCIDRs = list(l.str("UPSTREAM_DENY_CIDRS", ""))
	c.UpstreamAllowHTTPHosts = list(l.str("UPSTREAM_ALLOW_HTTP_HOSTS", ""))
	c.FeedModes = feedModes(l.str("FEED_MODES", ""), &l.errs)
	if c.FeedsFile = l.str("FEEDS_FILE", ""); c.FeedsFile != "" {
		f, err := feedconfig.LoadWith(l.readFile, c.FeedsFile)
		if err != nil {
			l.errorf("%sFEEDS_FILE: %v", prefix, err)
		} else {
			c.Feeds = &f
			c.mergeFeedsFile(f, l.raw("FEED_MODES") != "", l.raw("REQUIRE_PROTECTED_REF_FEEDS") != "", &l.errs)
		}
	}
	c.GitHubOIDCIssuer = l.str("GITHUB_OIDC_ISSUER", "")
	c.GitHubOIDCAudience = l.str("GITHUB_OIDC_AUDIENCE", "")
	c.GitHubOIDCRepositories = list(l.str("GITHUB_OIDC_REPOSITORIES", ""))
	c.GitHubOIDCGroups = list(l.str("GITHUB_OIDC_GROUPS", ""))
	c.GitHubOIDCProtectedRefs = list(l.str("GITHUB_OIDC_PROTECTED_REFS", ""))
	c.GitHubOIDCProtectedEnvironments = list(l.str("GITHUB_OIDC_PROTECTED_ENVIRONMENTS", ""))
	c.GitHubOIDCActorEmails = actorEmails(l.str("GITHUB_OIDC_ACTOR_EMAILS", ""), &l.errs)
	if c.GitHubOIDCAudience != "" && c.GitHubOIDCIssuer == "" {
		c.GitHubOIDCIssuer = "https://token.actions.githubusercontent.com"
	}
	c.OCIEndpoints = pairs("OCI_ENDPOINTS", l.str("OCI_ENDPOINTS", ""), &l.errs)
	c.HelmRepositories = helmRepos(l.str("HELM_REPOSITORIES", ""), &l.errs)
	if v := l.secret("OCI_TOKEN_KEY"); v != "" {
		c.OCITokenKey = key("OCI_TOKEN_KEY", v, &l.errs)
	}
	c.TerraformModuleURLKey = key("TERRAFORM_MODULE_URL_KEY", l.secret("TERRAFORM_MODULE_URL_KEY"), &l.errs)
	c.SessionKey = key("SESSION_KEY", l.secret("SESSION_KEY"), &l.errs)
	for _, v := range list(l.secret("SESSION_KEYS_PREVIOUS")) {
		if k := key("SESSION_KEYS_PREVIOUS", v, &l.errs); k != nil {
			c.SessionKeysPrevious = append(c.SessionKeysPrevious, k)
		}
	}
	l.loadAuthProviders(&c)
	c.TrustedProxies = l.prefixes("TRUSTED_PROXIES")
	c.OCIAnonymousPullCIDRs = l.prefixes("OCI_ANONYMOUS_PULL_CIDRS")
	c.OCIAnonymousPullFeeds = list(l.str("OCI_ANONYMOUS_PULL_FEEDS", ""))
	if err := c.LogLevel.UnmarshalText([]byte(l.str("LOG_LEVEL", "info"))); err != nil {
		l.errorf("%sLOG_LEVEL: %w", prefix, err)
	}
	reg, err := builtin.Load(l.readFile, c.ChecksFile)
	if err != nil {
		l.errorf("%sCHECKS_FILE: %v", prefix, err)
		reg = builtin.Registry()
	}
	c.Checks = reg
	c.CheckSettings = map[string]string{}
	for _, s := range reg.Settings() {
		if v := l.raw(s.Key); v != "" {
			c.CheckSettings[s.Key] = v
		}
	}
	errs := append(l.errs, c.validate()...)
	return c, errors.Join(errs...)
}

func list(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// pairs parses "a=b,c=d".
func pairs(name, s string, errs *[]error) map[string]string {
	out := map[string]string{}
	for _, kv := range list(s) {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || strings.TrimSpace(k) == "" || strings.TrimSpace(v) == "" {
			*errs = append(*errs, fmt.Errorf("%s%s: entry %q is not host=endpoint", prefix, name, kv))
			continue
		}
		out[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return out
}

// actorEmails parses "login=email,..."; logins are case-insensitive on GitHub.
func actorEmails(s string, errs *[]error) map[string]string {
	out := map[string]string{}
	for _, kv := range list(s) {
		login, email, ok := strings.Cut(kv, "=")
		login, email = strings.ToLower(strings.TrimSpace(login)), strings.TrimSpace(email)
		if !ok || login == "" || !strings.Contains(email, "@") {
			*errs = append(*errs, fmt.Errorf("%sGITHUB_OIDC_ACTOR_EMAILS: entry %q is not login=email", prefix, kv))
			continue
		}
		if _, dup := out[login]; dup {
			*errs = append(*errs, fmt.Errorf("%sGITHUB_OIDC_ACTOR_EMAILS: login %q is listed twice", prefix, login))
		}
		out[login] = email
	}
	return out
}

// helmRepos parses "alias=https://charts.example.com/path,...".
func helmRepos(s string, errs *[]error) map[string]string {
	out := map[string]string{}
	for _, kv := range list(s) {
		alias, u, ok := strings.Cut(kv, "=")
		alias, u = strings.TrimSpace(alias), strings.TrimSpace(u)
		pu, err := url.Parse(u)
		switch {
		case !ok || !helmAliasRe.MatchString(alias):
			*errs = append(*errs, fmt.Errorf("%sHELM_REPOSITORIES: entry %q is not alias=url (alias: lowercase letters, digits, - and _)", prefix, kv))
		case err != nil || (pu.Scheme != "https" && pu.Scheme != "http") || pu.Host == "":
			*errs = append(*errs, fmt.Errorf("%sHELM_REPOSITORIES: %s: %q is not an http(s) URL", prefix, alias, u))
		case out[alias] != "":
			*errs = append(*errs, fmt.Errorf("%sHELM_REPOSITORIES: alias %q listed twice", prefix, alias))
		default:
			out[alias] = strings.TrimSuffix(u, "/")
		}
	}
	return out
}

var helmAliasRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// feedModes parses "feed=mode,..." (mode enforce or shadow).
func feedModes(s string, errs *[]error) map[string]blocked.Mode {
	out := map[string]blocked.Mode{}
	for _, kv := range list(s) {
		name, v, ok := strings.Cut(kv, "=")
		name, v = strings.TrimSpace(name), strings.TrimSpace(v)
		if !ok || name == "" || v == "" {
			*errs = append(*errs, fmt.Errorf("%sFEED_MODES: entry %q is not feed=mode", prefix, kv))
			continue
		}
		m, err := blocked.ParseMode(v)
		if err != nil {
			*errs = append(*errs, fmt.Errorf("%sFEED_MODES: feed %q: %w", prefix, name, err))
			continue
		}
		if _, dup := out[name]; dup {
			*errs = append(*errs, fmt.Errorf("%sFEED_MODES: feed %q is listed twice", prefix, name))
			continue
		}
		out[name] = m
	}
	return out
}

// mergeFeedsFile applies the file's per-feed mode and protected-ref settings; when the matching
// variable is set as well, the two must agree.
func (c *Config) mergeFeedsFile(f feedconfig.File, envModes, envProtected bool, errs *[]error) {
	for _, s := range f.Feeds {
		if s.Mode != nil {
			cur, ok := c.FeedModes[s.Name]
			if !ok {
				cur = blocked.Enforce
			}
			switch {
			case !envModes:
				c.FeedModes[s.Name] = *s.Mode
			case cur != *s.Mode:
				*errs = append(*errs, fmt.Errorf("%sFEEDS_FILE: feed %q has mode %s but %sFEED_MODES says %s", prefix, s.Name, *s.Mode, prefix, cur))
			}
		}
		if s.RequireProtectedRef != nil {
			in := slices.Contains(c.ProtectedRefFeeds, s.Name)
			switch {
			case envProtected && in != *s.RequireProtectedRef:
				*errs = append(*errs, fmt.Errorf("%sFEEDS_FILE: feed %q has require_protected_ref %t but %sREQUIRE_PROTECTED_REF_FEEDS disagrees",
					prefix, s.Name, *s.RequireProtectedRef, prefix))
			case !envProtected && *s.RequireProtectedRef && !in:
				c.ProtectedRefFeeds = append(c.ProtectedRefFeeds, s.Name)
			case !envProtected && !*s.RequireProtectedRef && in:
				c.ProtectedRefFeeds = slices.DeleteFunc(c.ProtectedRefFeeds, func(n string) bool { return n == s.Name })
			}
		}
	}
}

// key decodes a base64 key of at least MinSessionKeyBytes; the empty string yields nil.
func key(name, v string, errs *[]error) []byte {
	if v == "" {
		return nil
	}
	b, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		b, err = base64.RawURLEncoding.DecodeString(v)
	}
	if err != nil || len(b) < MinSessionKeyBytes {
		*errs = append(*errs, fmt.Errorf("%s%s: must be base64 encoding at least %d bytes", prefix, name, MinSessionKeyBytes))
		return nil
	}
	return b
}

// MinSessionKeyBytes matches the minimum enforced by auth.NewSessionManager.
const MinSessionKeyBytes = 32

const maxSessionTTL = 24 * time.Hour

func (c Config) validate() []error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	for k, v := range map[string]string{"LISTEN_ADDR": c.ListenAddr, "METRICS_ADDR": c.MetricsAddr} {
		if _, _, err := net.SplitHostPort(v); err != nil {
			add("%s%s: invalid address %q", prefix, k, v)
		}
	}
	if c.ListenAddr == c.MetricsAddr {
		add("%sLISTEN_ADDR and %sMETRICS_ADDR must differ", prefix, prefix)
	}
	if (c.OIDCIssuer == "") != (c.OIDCClientID == "") {
		add("%sOIDC_ISSUER and %sOIDC_CLIENT_ID must be set together", prefix, prefix)
	}
	if (c.CIJWTIssuer == "") != (c.CIJWTAudience == "") {
		add("%sCI_JWT_ISSUER and %sCI_JWT_AUDIENCE must be set together", prefix, prefix)
	}
	if c.OIDCIssuer != "" {
		if c.OIDCClientSecret == "" {
			add("%sOIDC_CLIENT_SECRET is required when OIDC is configured", prefix)
		}
		if c.SessionKey == nil {
			add("%sSESSION_KEY is required when OIDC is configured", prefix)
		}
		if c.PublicURL == "" {
			add("%sPUBLIC_URL is required when OIDC is configured", prefix)
		}
	}
	if len(c.AuthProviders) > 0 || len(c.SkippedAuthProviders) > 0 {
		all := slices.Clone(c.AuthProviders)
		for _, s := range c.SkippedAuthProviders {
			p := s.Provider
			p.ClientSecret = "unset"
			all = append(all, p)
		}
		errs = append(errs, validateProviders(all)...)
		if c.SessionKey == nil && c.OIDCIssuer == "" {
			add("%sSESSION_KEY is required when sign-in providers are configured", prefix)
		}
		if c.PublicURL == "" && c.OIDCIssuer == "" {
			add("%sPUBLIC_URL is required when sign-in providers are configured", prefix)
		}
	}
	if c.PublicURL != "" {
		if u, err := url.Parse(c.PublicURL); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
			add("%sPUBLIC_URL: must be an http(s) origin without path, got %q", prefix, c.PublicURL)
		}
	}
	if c.SessionKey == nil && len(c.SessionKeysPrevious) > 0 {
		add("%sSESSION_KEYS_PREVIOUS requires %sSESSION_KEY", prefix, prefix)
	}
	if c.SessionTTL > maxSessionTTL {
		add("%sSESSION_TTL: must not exceed %s", prefix, maxSessionTTL)
	}
	if c.SessionIdleTimeout > c.SessionTTL {
		add("%sSESSION_IDLE_TIMEOUT: must not exceed SESSION_TTL (%s)", prefix, c.SessionTTL)
	}
	if d := c.RecheckInterval; d < time.Hour || (24*time.Hour%d != 0 && d%(24*time.Hour) != 0) {
		add("%sRECHECK_INTERVAL: %s must be at least 1h and divide 24h or be a whole number of days, so re-scans stay anchored at RECHECK_HOUR", prefix, d)
	}
	if c.APITokenMaxTTL < 24*time.Hour || c.APITokenMaxTTL > 5*8760*time.Hour {
		add("%sAPI_TOKEN_MAX_TTL: must be between 24h and 43800h (5 years), got %s", prefix, c.APITokenMaxTTL)
	}
	if c.SessionGroupRecheck > c.SessionIdleTimeout {
		add("%sSESSION_GROUP_RECHECK: must not exceed SESSION_IDLE_TIMEOUT (%s)", prefix, c.SessionIdleTimeout)
	}
	if slices.Contains(c.ProtectedRefFeeds, "none") {
		add("%sREQUIRE_PROTECTED_REF_FEEDS: \"none\" cannot be combined with feed names", prefix)
	}
	if c.CIJWTIssuer != "" && len(c.CIJWTNamespaces) == 0 {
		add("%sCI_JWT_NAMESPACES is required when the CI JWT issuer is set", prefix)
	}
	if c.GitHubOIDCAudience == "" && (c.GitHubOIDCIssuer != "" || len(c.GitHubOIDCRepositories) > 0) {
		add("%sGITHUB_OIDC_AUDIENCE is required to enable GitHub Actions OIDC", prefix)
	}
	if c.GitHubOIDCAudience != "" && len(c.GitHubOIDCRepositories) == 0 {
		add("%sGITHUB_OIDC_REPOSITORIES is required when GitHub Actions OIDC is enabled", prefix)
	}
	if c.GitHubOIDCIssuer != "" && strings.TrimRight(c.GitHubOIDCIssuer, "/") == strings.TrimRight(c.CIJWTIssuer, "/") {
		add("%sGITHUB_OIDC_ISSUER and %sCI_JWT_ISSUER must differ", prefix, prefix)
	}
	switch c.BlobBackend {
	case "":
	case "fs":
		if c.BlobFSRoot == "" {
			add("%sBLOB_FS_ROOT is required for the fs blob backend", prefix)
		}
	case "s3":
		if c.S3Bucket == "" {
			add("%sS3_BUCKET is required for the s3 blob backend", prefix)
		}
	default:
		add("%sBLOB_BACKEND: must be s3 or fs, got %q", prefix, c.BlobBackend)
	}
	if c.OCIPresignTTL > 0 && c.BlobBackend != "s3" {
		add("%sOCI_PRESIGN_TTL needs the s3 blob backend", prefix)
	}
	switch c.BlobDownloads {
	case "redirect":
	case "stream":
		if c.OCIPresignTTL > 0 {
			add("%sOCI_PRESIGN_TTL redirects to the store, which BLOB_DOWNLOADS=stream rules out", prefix)
		}
	default:
		add("%sBLOB_DOWNLOADS: must be redirect or stream, got %q", prefix, c.BlobDownloads)
	}
	for _, f := range c.Formats {
		if !slices.Contains(AllFormats, f) {
			add("%sFORMATS: unknown format %q", prefix, f)
		}
	}
	for _, s := range c.Scanners {
		if _, ok := c.Registry().Get(s); !ok {
			add("%sSCANNERS: unknown check %q (known: %s)", prefix, s, strings.Join(c.Registry().Names(), ", "))
		}
	}
	errs = append(errs, c.validateAnonymousPull()...)
	for _, f := range c.ScanLargeFormats {
		if !slices.Contains(AllFormats, f) {
			add("%sSCAN_LARGE_FORMATS: unknown format %q (known: %s)", prefix, f, strings.Join(AllFormats, ", "))
		}
	}
	for name, keys := range map[string][]string{"SCAN_TRUSTED_KEYS": c.ScanTrustedKeys, "AUDIT_ANCHOR_TRUSTED_KEYS": c.AuditAnchorTrustedKeys} {
		for _, k := range keys {
			if b, err := hex.DecodeString(k); err != nil || len(b) != 32 {
				add("%s%s: %q is not a hex Ed25519 public key", prefix, name, k)
			}
		}
	}
	for _, f := range slices.Sorted(maps.Keys(c.FeedModes)) {
		if c.FeedModes[f].IsShadow() && slices.Contains(c.ProtectedRefFeeds, f) && !c.AllowShadowProtected {
			add("%sFEED_MODES: feed %q is protected and would serve unapproved bytes in shadow mode; set %sALLOW_SHADOW_PROTECTED=true to allow", prefix, f, prefix)
		}
	}
	seen := map[string]string{}
	for _, r := range []struct{ env, name string }{
		{"GATEWAY", c.DatabaseRoles.Gateway}, {"JOBS", c.DatabaseRoles.Jobs},
		{"SCAN", c.DatabaseRoles.Scan}, {"AUDIT", c.DatabaseRoles.Audit},
	} {
		if !roleNameRe.MatchString(r.name) {
			add("%sDATABASE_ROLE_%s: %q must match %s", prefix, r.env, r.name, roleNameRe)
		}
		if prev, dup := seen[r.name]; dup {
			add("%sDATABASE_ROLE_%s and %sDATABASE_ROLE_%s must differ", prefix, prev, prefix, r.env)
		}
		seen[r.name] = r.env
	}
	return errs
}

// DSN returns the database DSN of role, falling back to DatabaseDSN.
func (c Config) DSN(role Role) string {
	v := map[Role]string{
		RoleMigrate: c.DatabaseDSNMigrate, RoleServe: c.DatabaseDSNGateway, RoleJobs: c.DatabaseDSNJobs,
		RoleScan: c.DatabaseDSNScan, RoleAudit: c.DatabaseDSNAudit,
	}[role]
	if v == "" {
		return c.DatabaseDSN
	}
	return v
}

// dsnEnv names the role-specific DSN variable.
func dsnEnv(role Role) string {
	switch role {
	case RoleServe:
		return prefix + "DATABASE_DSN_GATEWAY"
	case RoleMigrate, RoleScan, RoleJobs, RoleAudit:
		return prefix + "DATABASE_DSN_" + strings.ToUpper(string(role))
	}
	return prefix + "DATABASE_DSN"
}

// HasFormat reports whether format f is enabled.
func (c Config) HasFormat(f string) bool { return slices.Contains(c.Formats, f) }

// Require checks what role needs beyond the generic validation; it fails closed.
func (c Config) Require(role Role) error {
	var errs []error
	need := func(ok bool, format string, a ...any) {
		if !ok {
			errs = append(errs, fmt.Errorf(format, a...))
		}
	}
	need(c.DSN(role) != "", "%s (or %sDATABASE_DSN) is required", dsnEnv(role), prefix)
	if role == RoleMigrate || role == RoleAudit {
		return errors.Join(errs...)
	}
	need(c.BlobBackend != "", "%sBLOB_BACKEND is required (s3 or fs)", prefix)
	switch role {
	case RoleServe, RoleJobs:
		need(c.PublicURL != "", "%sPUBLIC_URL is required", prefix)
		need(c.PolicyFile != "", "%sPOLICY_FILE is required", prefix)
		if role == RoleServe && c.HasFormat("oci") {
			need(c.OCITokenKey != nil || c.OCIAnonymousPull,
				"%sOCI_TOKEN_KEY is required for the oci format (or set %sOCI_ANONYMOUS_PULL=true)", prefix, prefix)
		}
	case RoleScan:
		need(c.ScanKey != "", "%sSCAN_KEY is required for the scan worker", prefix)
		need(len(c.Scanners) > 0, "%sSCANNERS is required for the scan worker", prefix)
	default:
		errs = append(errs, fmt.Errorf("unknown role %q", role))
	}
	return errors.Join(errs...)
}

// ScanLaneConcurrency splits ScanConcurrency into the default and large lanes; each gets at least one worker.
func (c Config) ScanLaneConcurrency() (small, large int) {
	return max(1, c.ScanConcurrency-c.ScanLargeConcurrency), c.ScanLargeConcurrency
}

// validateAnonymousPull keeps network-scoped anonymous pulls narrow: never every address, never a network a trusted
// proxy sits in (its requests without X-Forwarded-For would pass as the proxy's own), never combined with the
// unscoped switch.
func (c Config) validateAnonymousPull() []error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	if c.OCIAnonymousPull && len(c.OCIAnonymousPullCIDRs) > 0 {
		add("%sOCI_ANONYMOUS_PULL_CIDRS cannot be combined with %sOCI_ANONYMOUS_PULL=true, which admits every network", prefix, prefix)
	}
	for _, p := range c.OCIAnonymousPullCIDRs {
		if p.Bits() == 0 {
			add("%sOCI_ANONYMOUS_PULL_CIDRS: %s admits every address; name the node networks", prefix, p)
		}
		for _, t := range c.TrustedProxies {
			if p.Overlaps(t) {
				add("%sOCI_ANONYMOUS_PULL_CIDRS: %s overlaps trusted proxy %s; a proxy must not be able to pull anonymously", prefix, p, t)
			}
		}
	}
	if len(c.OCIAnonymousPullFeeds) > 0 && !c.OCIAnonymousPull && len(c.OCIAnonymousPullCIDRs) == 0 {
		add("%sOCI_ANONYMOUS_PULL_FEEDS needs %sOCI_ANONYMOUS_PULL_CIDRS (or %sOCI_ANONYMOUS_PULL)", prefix, prefix, prefix)
	}
	return errs
}
