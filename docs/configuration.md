# Configuration reference

Yardlock is configured only through environment variables. This page lists every `YARDLOCK_*` variable the code
reads; `internal/config/configdoc_test.go` fails when a variable read in `internal/` or `cmd/` is missing here, or
when this page lists one that nothing reads.

The Helm chart sets these from `values.yaml` (`config.*`, `secrets.*`); see [Kubernetes](deploy/kubernetes.md).

## How values are read

- Every server command (`serve`, `migrate`, `worker`, `audit`, `feeds`, `shadow-report`, `vuln-db`) loads and validates
  the whole set, so a malformed value fails any of them, even one the command does not use.
- Values are trimmed. Empty means unset and selects the default.
- Lists are comma-separated. Durations use Go syntax (`90s`, `5m`, `12h`). Booleans accept `true`/`false`/`1`/`0`.
- Secrets (marked *secret*) also have a `_FILE` form naming a file whose content is the value, e.g.
  `YARDLOCK_SESSION_KEY_FILE`. Setting both forms is an error.
- "Read by" names the processes that use the value: `serve` (gateway), `jobs` (`worker --role=jobs`), `scan`
  (`worker --role=scan`), `migrate`, `audit` (`audit verify|anchor`), `feeds`, `shadow-report`, `vuln-db`, and `client`
  (the API client commands such as `request` and `approve`).

## Server

| Variable | Default | Required when | Read by | Description |
| --- | --- | --- | --- | --- |
| `YARDLOCK_LISTEN_ADDR` | `:8080` | | serve | Address of the HTTP listener (API, UI, package endpoints). |
| `YARDLOCK_METRICS_ADDR` | `:9090` | | serve | Address of the Prometheus metrics listener; must differ from the listen address. |
| `YARDLOCK_PUBLIC_URL` | | serve, jobs; any sign-in configured | serve, jobs | External origin (`https://host[:port]`, no path); base of client URLs, OIDC redirect and CSRF origin check. |
| `YARDLOCK_WEB_DIR` | | | serve | Directory of the built web UI to serve; unset serves no UI. |
| `YARDLOCK_REQUEST_TIMEOUT` | `60s` | | serve | Bound on API and manifest requests; a blob download is cut only when no bytes flow for this long. |
| `YARDLOCK_SHUTDOWN_TIMEOUT` | `30s` | | serve | Grace period for in-flight requests on shutdown. |
| `YARDLOCK_TRUSTED_PROXIES` | | behind a proxy | serve | CIDRs or addresses whose `X-Forwarded-For` names the client for per-IP sign-in limits and for `YARDLOCK_OCI_ANONYMOUS_PULL_CIDRS`. |
| `YARDLOCK_FORMATS` | `terraform,npm,oci,raw` | | serve, jobs | Package formats to enable, out of `terraform`, `npm`, `oci`, `raw`, `go`, `terraform-module`, `helm`. The policy needs a `required_scanners` entry for every enabled format (docs/checks.md), so add it before enabling `go`, `terraform-module` or `helm`. |

## Database

| Variable | Default | Required when | Read by | Description |
| --- | --- | --- | --- | --- |
| `YARDLOCK_DATABASE_DSN` | | no role-specific DSN | all server commands | *secret*. PostgreSQL DSN used by every role without its own DSN (dev and single-role installs). |
| `YARDLOCK_DATABASE_DSN_MIGRATE` | | | migrate | *secret*. Schema owner DSN. |
| `YARDLOCK_DATABASE_DSN_GATEWAY` | | | serve, feeds, shadow-report | *secret*. DSN of the gateway role. |
| `YARDLOCK_DATABASE_DSN_JOBS` | | | jobs | *secret*. DSN of the jobs worker role. |
| `YARDLOCK_DATABASE_DSN_SCAN` | | | scan | *secret*. DSN of the scan worker role. |
| `YARDLOCK_DATABASE_DSN_AUDIT` | | | audit | *secret*. DSN of the audit role (read-only on the audit log). |
| `YARDLOCK_DATABASE_ROLE_GATEWAY` | `yardlock_gateway` | | migrate, serve | Gateway role name; a role-specific DSN must connect as it. |
| `YARDLOCK_DATABASE_ROLE_JOBS` | `yardlock_jobs` | | migrate, jobs | Jobs worker role name. |
| `YARDLOCK_DATABASE_ROLE_SCAN` | `yardlock_scan` | | migrate, scan | Scan worker role name. |
| `YARDLOCK_DATABASE_ROLE_AUDIT` | `yardlock_audit` | | migrate, audit | Audit role name. |
| `YARDLOCK_DATABASE_MANAGE_ROLES` | `true` | | migrate | Create and grant the runtime roles; `false` when a DBA applies `yardlock migrate --print-roles` by hand. |

The `_FILE` forms are `YARDLOCK_DATABASE_DSN_FILE`, `YARDLOCK_DATABASE_DSN_MIGRATE_FILE`,
`YARDLOCK_DATABASE_DSN_GATEWAY_FILE`, `YARDLOCK_DATABASE_DSN_JOBS_FILE`, `YARDLOCK_DATABASE_DSN_SCAN_FILE` and
`YARDLOCK_DATABASE_DSN_AUDIT_FILE`.

## Blob storage

| Variable | Default | Required when | Read by | Description |
| --- | --- | --- | --- | --- |
| `YARDLOCK_BLOB_BACKEND` | (none) | serve, jobs, scan, audit anchor | serve, jobs, scan, audit | `s3` or `fs`. No default, so a missing setting cannot silently pick one. |
| `YARDLOCK_BLOB_DOWNLOADS` | `redirect` | | serve | `redirect`: with the `s3` backend, npm, Terraform provider, Go, Helm and raw downloads answer with a 5-minute presigned URL, so clients must reach the bucket. `stream`: every download passes through the gateway and clients never see the object store (more gateway bandwidth); Terraform provider archives then use signed gateway URLs (`YARDLOCK_TERRAFORM_MODULE_URL_KEY`). Excludes `YARDLOCK_OCI_PRESIGN_TTL`. The `fs` backend always streams. |
| `YARDLOCK_BLOB_FS_ROOT` | | backend `fs` | serve, jobs, scan, audit | Root directory of the `fs` backend. |
| `YARDLOCK_S3_BUCKET` | | backend `s3` | serve, jobs, scan, audit | Bucket of approved artifacts. |
| `YARDLOCK_S3_ENDPOINT` | | non-AWS S3 | serve, jobs, scan, audit | Custom S3 endpoint (MinIO, SeaweedFS). |
| `YARDLOCK_S3_REGION` | `us-east-1` | | serve, jobs, scan, audit | S3 region. Credentials come from the standard AWS chain. |
| `YARDLOCK_S3_PATH_STYLE` | `true` with an endpoint, else `false` | | serve, jobs, scan, audit | Use path-style S3 addressing. |

## Authentication and sessions

| Variable | Default | Required when | Read by | Description |
| --- | --- | --- | --- | --- |
| `YARDLOCK_OIDC_ISSUER` | | OIDC sign-in | serve | Issuer URL of the default OIDC provider; set together with the client ID. |
| `YARDLOCK_OIDC_CLIENT_ID` | | OIDC sign-in | serve | OIDC client ID. |
| `YARDLOCK_OIDC_CLIENT_SECRET` | | OIDC sign-in | serve | *secret*. OIDC client secret (`YARDLOCK_OIDC_CLIENT_SECRET_FILE`). |
| `YARDLOCK_OIDC_SCOPES` | `openid,profile,email,offline_access` | | serve | Scopes requested from the OIDC provider. |
| `YARDLOCK_OIDC_GROUPS_CLAIM` | `groups` | | serve | ID token claim holding the user's groups. |
| `YARDLOCK_OIDC_DISPLAY_NAME` | `Single sign-on` | | serve | Label of the OIDC button on the sign-in page. |
| `YARDLOCK_AUTH_PROVIDERS_FILE` | | more sign-in providers | serve | YAML file of further sign-in providers; a provider with a missing client secret is skipped. |
| `YARDLOCK_SESSION_KEY` | | any sign-in configured | serve | *secret*. Base64 session signing key, at least 32 bytes (`YARDLOCK_SESSION_KEY_FILE`). |
| `YARDLOCK_SESSION_KEYS_PREVIOUS` | | | serve | *secret*. Comma-separated previous keys that still verify sessions during rotation (`YARDLOCK_SESSION_KEYS_PREVIOUS_FILE`). |
| `YARDLOCK_SESSION_TTL` | `12h` | | serve | Absolute session lifetime. |
| `YARDLOCK_SESSION_IDLE_TIMEOUT` | `1h` | | serve | Idle sessions end after this; at most the TTL. |
| `YARDLOCK_SESSION_GROUP_RECHECK` | `5m` | | serve | How often groups are re-read from the identity provider; at most the idle timeout. |
| `YARDLOCK_ADMIN_GROUPS` | | | serve | Groups that may end any user's sessions and assign groups. |
| `YARDLOCK_MEMBER_GROUPS` | | | serve | Groups that grant only sign-in, reading and requesting; listed so admins can assign them. |
| `YARDLOCK_REVOKER_GROUPS` | | | serve | Groups that may revoke a version in any feed without being approvers. |
| `YARDLOCK_AUDIT_GROUPS` | (API default) | | serve | Groups that may read the audit log through the API. |
| `YARDLOCK_API_TOKENS_FILE` | | static API tokens | serve | JSON file of hashed static API tokens (`sha256`, `subject`, `display`, `groups`, optional `expires_at` in RFC 3339). |
| `YARDLOCK_API_TOKEN_MAX_TTL` | `8760h` (365 days) | | serve | Longest lifetime a user may give a personal API token; between `24h` and `43800h`. New tokens default to 90 days, or to this when it is shorter. |
| `YARDLOCK_API_TOKEN_MAX_ACTIVE` | `20` | | serve | Most personal API tokens one user may have that are neither revoked nor expired (1 to 1000). |
| `YARDLOCK_CI_JWT_ISSUER` | | CI pipeline auth | serve | Issuer of CI job JWTs (e.g. GitLab); set together with the audience. |
| `YARDLOCK_CI_JWT_AUDIENCE` | | CI pipeline auth | serve | Expected `aud` of CI job JWTs. |
| `YARDLOCK_CI_JWT_NAMESPACES` | | CI issuer set | serve | Project namespaces whose pipelines are accepted. |
| `YARDLOCK_CI_JWT_GROUPS` | | | serve | Groups granted to every verified pipeline principal. Pipelines never approve or promote, so approver groups here grant nothing. |
| `YARDLOCK_GITHUB_OIDC_AUDIENCE` | | GitHub Actions auth | serve | Expected `aud` of GitHub Actions OIDC tokens (the workflow asks for it); setting it turns GitHub Actions auth on. See [terraform.md](clients/terraform.md#github-actions). |
| `YARDLOCK_GITHUB_OIDC_ISSUER` | `https://token.actions.githubusercontent.com` | | serve | Token issuer; keys come from `<issuer>/.well-known/jwks`. GitHub Enterprise Server: `https://<host>/_services/token`. Must differ from `YARDLOCK_CI_JWT_ISSUER`. |
| `YARDLOCK_GITHUB_OIDC_REPOSITORIES` | | GitHub audience set | serve | Comma-separated owners (`acme`) and repositories (`acme/app`) whose workflows are accepted, case-insensitive; every other repository's token is refused. A `:<id>` suffix (`acme:65`, `acme/app:74`) also requires `repository_owner_id` / `repository_id`, so a deleted and re-registered name does not pass. |
| `YARDLOCK_GITHUB_OIDC_PROTECTED_REFS` | | | serve | Full refs that count as protected (`refs/heads/main`, `refs/tags/v*`; a trailing `*` matches a prefix). GitHub tokens carry no `ref_protected` claim, so a workflow is protected only through this list or the environments below; protect these refs on GitHub (branch protection, tag rulesets). Ignored for `pull_request_target` and `workflow_run` runs. |
| `YARDLOCK_GITHUB_OIDC_PROTECTED_ENVIRONMENTS` | | | serve | `environment` claims that count as protected, case-insensitive. Restrict those environments on GitHub (deployment branches, required reviewers). |
| `YARDLOCK_GITHUB_OIDC_ACTOR_EMAILS` | | | serve | `login=email` pairs mapping GitHub logins to the verified email the person signs in to Yardlock with, so the run's `actor` cannot approve its own request. Unmapped actors are recorded as `github:<login>`, which matches no Yardlock sign-in. |
| `YARDLOCK_GITHUB_OIDC_GROUPS` | | | serve | Groups granted to every verified GitHub Actions workflow. As for GitLab pipelines, approver groups grant nothing. |

## Formats and upstreams

| Variable | Default | Required when | Read by | Description |
| --- | --- | --- | --- | --- |
| `YARDLOCK_TERRAFORM_HOSTNAME` | `registry.terraform.io` | | serve, jobs | The only provider registry hostname the Terraform mirror answers for. |
| `YARDLOCK_TERRAFORM_UPSTREAM` | `https://registry.terraform.io` | | serve, jobs | Upstream Terraform registry. |
| `YARDLOCK_NPM_UPSTREAM` | `https://registry.npmjs.org` | | serve, jobs | Upstream npm registry. |
| `YARDLOCK_NPM_KEYS_FILE` | | pinned registry keys | serve, jobs | `/-/npm/v1/keys` document whose keys verify npm registry signatures. |
| `YARDLOCK_NPM_ALLOW_UNSIGNED` | `false` | | serve, jobs | Accept npm versions without a registry signature (integrity is still enforced). |
| `YARDLOCK_OCI_TOKEN_KEY` | | serve with `oci`, unless anonymous pull | serve | *secret*. Base64 key, at least 32 bytes, that signs registry bearer tokens (`YARDLOCK_OCI_TOKEN_KEY_FILE`). |
| `YARDLOCK_OCI_ANONYMOUS_PULL` | `false` | | serve | Allow OCI pulls without a token, from anywhere. Prefer `YARDLOCK_OCI_ANONYMOUS_PULL_CIDRS`. |
| `YARDLOCK_OCI_ANONYMOUS_PULL_CIDRS` | (off) | | serve | CIDRs (e.g. the node subnets) that get anonymous pull tokens, for containerd and dockerd, which cannot send credentials to a mirror. The client address is the TCP peer, or the `X-Forwarded-For` hop behind `YARDLOCK_TRUSTED_PROXIES`; a forwarded request from any other peer is never anonymous. Tokens work only from the network they were issued to; pulls are logged as `anonymous:<cidr>`. Refused: `/0`, overlap with a trusted proxy, combination with `YARDLOCK_OCI_ANONYMOUS_PULL`. Other clients still need `YARDLOCK_OCI_TOKEN_KEY` tokens. See [securing your environment](securing-your-environment.md#3-kubernetes-nodes-and-admission). |
| `YARDLOCK_OCI_ANONYMOUS_PULL_FEEDS` | (all feeds) | | serve | Feeds anonymous pulls (either variable above) may read; must exist. With a default feed, names that are not a feed count as that feed. |
| `YARDLOCK_OCI_ENDPOINTS` | | private registries | serve, jobs | `host=endpoint,...`: maps a registry host in image names to the host dialled; every key is an allowed registry. |
| `YARDLOCK_OCI_PLATFORMS` | (all) | | serve, jobs | Allow-list of `os/arch[/variant]` kept from image indexes. |
| `YARDLOCK_OCI_DEFAULT_FEED` | (off) | | serve | Feed that serves OCI names whose first element is not a known feed, as Docker Hub names, so the gateway can act as a `registry-mirrors` entry; must name an existing feed. |
| `YARDLOCK_OCI_PRESIGN_TTL` | (off) | | serve | Redirect OCI blob GETs to presigned S3 URLs valid this long; needs backend `s3` and clients that reach S3. |
| `YARDLOCK_RAW_ARTIFACTS_FILE` | | raw format used | serve, jobs | File declaring the raw download artifacts. |
| `YARDLOCK_GO_UPSTREAM` | `https://proxy.golang.org` | | serve, jobs | Upstream GOPROXY Go modules are fetched from. |
| `YARDLOCK_GO_SUMDB` | `sum.golang.org+033de0ae+Ac4zctda0e5eza+HJyk9SxEdh+s3Ux18htTTAD8OuAn8 https://sum.golang.org` | | serve, jobs | Checksum database every Go module version is verified against, as `<verifier key> [<url>]` (GOSUMDB syntax; the URL defaults to `https://<name>`). There is no `off`. |
| `YARDLOCK_TERRAFORM_MODULE_UPSTREAM` | `https://registry.terraform.io` | | serve, jobs | Upstream module registry (e.g. `https://registry.opentofu.org`). Module archives are fetched from where it points: https archive hosts and `codeload.github.com`. |
| `YARDLOCK_TERRAFORM_MODULE_URL_KEY` | (per process) | more than one gateway replica | serve | *secret*. Base64 key, at least 32 bytes, that signs the short-lived module archive URLs handed to terraform, and provider archive URLs when they are not presigned (`YARDLOCK_TERRAFORM_MODULE_URL_KEY_FILE`). Every replica must share it; unset, each process makes its own and archive downloads fail when they land on another replica. |
| `YARDLOCK_TERRAFORM_MODULE_DEFAULT_FEED` | (off) | | serve | Feed advertised at `/.well-known/terraform.json`, so module sources may name the gateway's host (`<host>/<namespace>/<name>/<system>`); must name an existing feed. |
| `YARDLOCK_HELM_REPOSITORIES` | | Helm HTTP repositories used | serve, jobs | `alias=url,...`: upstream chart repositories (the URL holding `index.yaml`); clients use `<public>/<feed>/helm/<alias>`, packages are `<alias>/<chart>` (docs/clients/helm.md). |
| `YARDLOCK_HELM_KEYRING_FILE` | | | serve, jobs | PGP public keyring (armored or GnuPG legacy binary); when set, a chart `.prov` file must verify against it or the version is refused. Charts without `.prov` are still accepted. |
| `YARDLOCK_UPSTREAM_ALLOW_CIDRS` | | internal mirrors | serve, jobs | Private ranges upstream fetches may reach despite the default deny. |
| `YARDLOCK_UPSTREAM_DENY_CIDRS` | | | serve, jobs | Extra ranges upstream fetches refuse (e.g. cluster service CIDRs). |
| `YARDLOCK_UPSTREAM_ALLOW_HTTP_HOSTS` | | | serve, jobs | Upstream hosts that may be fetched over plain `http`. |

OCI upstream credentials are read per registry host as `YARDLOCK_OCI_<HOST>_USERNAME` and
`YARDLOCK_OCI_<HOST>_PASSWORD` (each with a `_FILE` form), where `<HOST>` is the host upper-cased with every
non-alphanumeric character replaced by `_` (Docker Hub is `DOCKER_IO`). Read by serve and jobs.

## Feeds and policy

| Variable | Default | Required when | Read by | Description |
| --- | --- | --- | --- | --- |
| `YARDLOCK_POLICY_FILE` | | serve, jobs | serve, jobs | Approval policy file. |
| `YARDLOCK_POLICY_POLL_INTERVAL` | `5s` | | serve, jobs | How often the policy file is checked for changes. |
| `YARDLOCK_FEEDS_FILE` | | | serve, jobs | YAML declaring the feeds (approvers, TTLs, promotion, mode, protected ref), applied by the gateway at start; feeds it does not list are kept. Its mode and protected-ref settings must agree with the two variables below when both are set. `yardlock feeds apply` stores the same file, mode included, without a restart. |
| `YARDLOCK_FEED_MODES` | (all `enforce`) | | serve, jobs | `feed=shadow\|enforce,...` for feeds whose stored mode is unset (no `mode:` in the applied feeds file); a shadow feed serves unapproved bytes and records what it would have blocked. Precedence: [shadow-mode runbook](runbooks/shadow-mode.md). |
| `YARDLOCK_ALLOW_SHADOW_PROTECTED` | `false` | | serve, jobs | Allow shadow mode on protected-ref feeds. |
| `YARDLOCK_REQUIRE_PROTECTED_REF_FEEDS` | `staging,prod` | | serve, jobs | Feeds a pipeline may only request into from a protected ref: a pipeline request whose promotion chain (up to its target) includes one of them needs a protected ref. Merge-request pipelines may still request sandbox-only targets. `none` for no feed. |
| `YARDLOCK_NOTIFY_SINKS_FILE` | | notifications | serve, jobs | JSON list of notification sinks (Slack incoming webhooks, signed webhooks); see [notifications.md](notifications.md). |
| `YARDLOCK_FEED_WATCH_INTERVAL` | `5s` | | serve | How often the gateway polls for feed changes, feed modes included. |

## Scanning

| Variable | Default | Required when | Read by | Description |
| --- | --- | --- | --- | --- |
| `YARDLOCK_SCANNERS` | | scan | scan, vuln-db | Checks to run: built-ins `noop`, `integrity`, `npm-heuristics`, `eol`, `trivy`, `osv`, `grype`, `trivy-config`, `helm-images`, plus any from the checks file ([checks.md](checks.md)). |
| `YARDLOCK_CHECKS_FILE` | | external checks | all server commands | YAML declaring external checks, added to the built-in registry. |
| `YARDLOCK_SCAN_KEY` | | scan | scan | *secret*. Hex Ed25519 seed the scan worker signs verdicts with. Pass it as the variable, not `YARDLOCK_SCAN_KEY_FILE`: the worker hides its own environment from the checks it runs, but a key file stays readable to them (the worker logs a warning). |
| `YARDLOCK_SCAN_TRUSTED_KEYS` | | | serve, jobs | Hex Ed25519 public keys whose verdicts the gateway trusts. |
| `YARDLOCK_SCAN_TIMEOUT` | `5m` | | scan | Time limit of one scan. |
| `YARDLOCK_SCAN_CONCURRENCY` | `2` | | scan | Parallel scans per worker (1-256), both lanes together: the default lane (River queue `scan`) gets this minus `YARDLOCK_SCAN_LARGE_CONCURRENCY`, at least 1. At `1` the two lanes share one slot and take turns. |
| `YARDLOCK_SCAN_LARGE_CONCURRENCY` | `1` | | scan | Parallel scans per worker in the large lane (River queue `scan_large`), so big artifacts never hold up small ones (1-256); see the next two variables for what counts as large. |
| `YARDLOCK_SCAN_LARGE_MIN_SIZE` | `64Mi` | | serve, jobs | Versions whose files add up to at least this many bytes (suffix `Ki`, `Mi`, `Gi`) scan in the large lane; `0` sends only `YARDLOCK_SCAN_LARGE_FORMATS` there. |
| `YARDLOCK_SCAN_LARGE_FORMATS` | `oci,helm` | | serve, jobs | Formats that always scan in the large lane, whatever their size. |
| `YARDLOCK_SCAN_ALLOW_PRIVILEGED_DB` | `false` | | scan | Development only: let the scan worker start with a database role that can write approvals. |
| `YARDLOCK_VULN_CACHE_DIR` | | `trivy`, `osv` or `grype` enabled | scan, vuln-db | Offline vulnerability database root shared by the CLI checks. |
| `YARDLOCK_TRIVY_BINARY` | `trivy` | | scan, vuln-db | Path or `PATH` name of the trivy binary. |
| `YARDLOCK_TRIVY_FAIL_SEVERITY` | `critical` | | scan | Lowest finding severity that fails the verdict; `none` disables. |
| `YARDLOCK_TRIVY_WARN_SEVERITY` | `high` | | scan | Lowest finding severity that warns; `none` disables. |
| `YARDLOCK_TRIVY_CONFIG_FAIL_SEVERITY` | `none` | | scan | `trivy-config` (Helm charts): lowest misconfiguration severity that fails the verdict; `none` disables. A fail is a reject no approver can override, so operator charts (RBAC on secrets and webhooks) would never be usable at `critical`. |
| `YARDLOCK_TRIVY_CONFIG_WARN_SEVERITY` | `high` | | scan | `trivy-config`: lowest misconfiguration severity that warns; `none` disables. |
| `YARDLOCK_OSV_BINARY` | `osv-scanner` | | scan, vuln-db | Path or `PATH` name of the osv-scanner binary. |
| `YARDLOCK_OSV_FAIL_SEVERITY` | `critical` | | scan | As for trivy. |
| `YARDLOCK_OSV_WARN_SEVERITY` | `high` | | scan | As for trivy. |
| `YARDLOCK_GRYPE_BINARY` | `grype` | | scan, vuln-db | Path or `PATH` name of the grype binary. |
| `YARDLOCK_GRYPE_FAIL_SEVERITY` | `critical` | | scan | As for trivy. |
| `YARDLOCK_GRYPE_WARN_SEVERITY` | `high` | | scan | As for trivy. |
| `YARDLOCK_GRYPE_DB_MAX_AGE` | `120h` | | scan | Refuse a grype database built longer ago than this; `0` disables the check. |

External checks may not receive any `YARDLOCK_*` variable in their environment.

Helm sets the check settings above (except `YARDLOCK_VULN_CACHE_DIR`) on the scan worker from `config.scan.settings`,
keyed without the prefix (`{TRIVY_CONFIG_FAIL_SEVERITY: high}`); other worker variables go in `worker.extraEnv`.

## Jobs

| Variable | Default | Required when | Read by | Description |
| --- | --- | --- | --- | --- |
| `YARDLOCK_BLOB_GC_ENABLED` | `false` | | jobs | Run the periodic blob garbage collection (unreferenced or rejected-only quarantine blobs). |
| `YARDLOCK_BLOB_GC_EVERY` | `6h` | | jobs | Interval of the blob garbage collection job. |
| `YARDLOCK_BLOB_GC_GRACE` | `168h` | | jobs | Minimum age of a blob, and time since rejection, before garbage collection may delete it. |
| `YARDLOCK_BLOB_GC_APPROVED_RETENTION` | (off) | | jobs | Also delete approved-zone copies of versions rejected, expired or revoked everywhere for this long. |
| `YARDLOCK_EVALUATE_POLL_INTERVAL` | `2s` | | jobs | How often the jobs worker looks for stored verdicts to evaluate. |
| `YARDLOCK_EXPIRE_EVERY` | `5m` | | jobs | Interval of the approval expiry job. |
| `YARDLOCK_PROMOTE_EVERY` | `15m` | | jobs | Interval of the scheduled feed promotion job. |
| `YARDLOCK_RECHECK_HOUR` | `2` | | jobs | UTC hour (0-23) the advisory re-scan of approved versions is anchored at. |
| `YARDLOCK_RECHECK_INTERVAL` | `24h` | | jobs | Re-scan cadence from `YARDLOCK_RECHECK_HOUR`: at least `1h`, and a divisor of 24h (`6h` = 02:00, 08:00, ...) or whole days (`48h`). Each run enqueues one scan per approved version in batches of 100 a minute apart. New findings go to the feed's `monitor` setting (see [product.md](product.md#approved-then-vulnerable)). |
| `YARDLOCK_RENEWAL_WINDOW` | `720h` | | jobs | Approvals that expire within this window are filed, per feed, into one open `renewal` request; `0` turns the renewal job off. |
| `YARDLOCK_RENEWAL_EVERY` | `1h` | | jobs | Interval of the renewal job. |

## Audit

| Variable | Default | Required when | Read by | Description |
| --- | --- | --- | --- | --- |
| `YARDLOCK_AUDIT_ANCHOR_KEY_FILE` | | `audit anchor` | audit | Ed25519 private key that signs the audit chain head. |
| `YARDLOCK_AUDIT_ANCHOR_TRUSTED_KEYS` | | `audit verify --anchors` | audit | Hex Ed25519 public keys accepted on stored anchors; `audit anchor` verifies the chain against them before writing. |
| `YARDLOCK_AUDIT_ANCHOR_BUCKET` | `YARDLOCK_S3_BUCKET` | | audit | Bucket that receives anchors under `audit-anchors/`. |
| `YARDLOCK_AUDIT_ANCHOR_RETENTION` | (bucket default) | | audit | S3 Object Lock (compliance) retention set on each anchor. |

## Observability

| Variable | Default | Required when | Read by | Description |
| --- | --- | --- | --- | --- |
| `YARDLOCK_LOG_LEVEL` | `info` | | all server commands | `debug`, `info`, `warn` or `error`; logs are JSON on stderr. |

Every server process serves Prometheus metrics on `YARDLOCK_METRICS_ADDR`. Metrics and traces are also pushed over
OTLP/HTTP when `OTEL_EXPORTER_OTLP_ENDPOINT` is set (serve and both worker roles); the other standard `OTEL_*`
variables (headers, temporality, interval, resource attributes) apply. See [observability](observability.md) for the
metrics, the alerts and the trends to watch.

## Client commands

| Variable | Default | Required when | Read by | Description |
| --- | --- | --- | --- | --- |
| `YARDLOCK_URL` | | no `--url` | client | Server base URL. |
| `YARDLOCK_TOKEN` | | no `--token` | client | API token. |
| `YARDLOCK_FEED` | | | client | Default feed for `why`, `setup`, `sbom`, `changes` and the MCP server's tools when `--feed` is not given. |

## Local and development only

- `YARDLOCK_SCAN_ALLOW_PRIVILEGED_DB=true` and a single `YARDLOCK_DATABASE_DSN` for every role are for development;
  production uses the role-specific DSNs.
- The development identity provider (`cmd/devidp`) reads `DEVIDP_LISTEN`, `DEVIDP_CONFIG` and `DEVIDP_BASE_PATH`, and
  writes `YARDLOCK_SCAN_TRUSTED_KEYS` and `YARDLOCK_AUDIT_ANCHOR_TRUSTED_KEYS` for the local stack. See
  [local stack](runbooks/local.md).
