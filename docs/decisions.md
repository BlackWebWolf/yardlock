# Design decisions

The decisions Yardlock is built on, one line each. The reasoning behind the larger ones is in the [ADRs](adr/).
Changing one is a design change: open an issue first.

## Architecture

| Topic | Decision |
|---|---|
| Shape | One Go binary (`cmd/yardlock`) runs as a stateless gateway, a jobs worker and isolated scan workers; PostgreSQL holds the catalog, queue and audit log, and an S3-compatible store holds the files (ADR 0001) |
| Storage | Files are content-addressed and pinned by digest at first fetch; quarantine and approved copies are kept apart, and only approved copies are served (ADR 0002) |
| Downloads | Clients get approved files from presigned store URLs by default, or through the gateway only when they must not reach the store (ADR 0002) |
| Feeds | Each environment is a feed (`sandbox`, `staging`, `prod` by default) with its own approvers, release-age gate, expiry and mode; metadata is filtered per feed, so clients see only approved versions (ADR 0003) |
| Feed configuration | Feeds are declared in one file and applied idempotently at start or with `yardlock feeds apply`, with every change audited |
| Routing | Every format lives under `/{feed}/{format}/...`; OCI uses `/v2/{feed}/...` with the Docker token handshake (ADR 0009) |
| Version states | A version moves through a fixed state machine (discovered, requested, fetched into quarantine, needs review, approved, rejected, expired, revoked); expiry and revocation are global and take it out of every feed (ADR 0004) |
| Approval data | Approvals live in the database, not in Git |
| Dependencies | Go with chi, pgx and River; dev tools pinned as Go tool dependencies; no copyleft licences in the binary or the web UI (`make licenses` enforces it) |

## Approval model

| Topic | Decision |
|---|---|
| Requests | Every new version enters through a request: one version, a lockfile, a Dockerfile or a manifest. Kinds are normal, seed, break-glass and renewal (ADR 0010) |
| Request chains | A request targets the end of a promotion chain (normally prod) and advances feed by feed; each feed's policy and approvers decide its step, no feed is skipped, and a step's release-age hold cannot be waived |
| Four eyes | The requester never approves their own request, in any feed or step |
| Approver groups | Each feed names its approver groups; a feed without any cannot be approved into (fail closed) |
| Policy | Written in YAML: auto-approve, hold until a release is old enough, send to review, or reject. Invariants over every rule: a failed scan rejects; a warning, error or missing check sends to review |
| Checks | Checks are registered in one place (name, kinds, formats, settings); policies require kinds such as vulnerability or malware, or specific checks. Operators can add command-line checks that emit SARIF, CycloneDX VEX or OSV (ADR 0012) |
| Required checks | The policy names the checks each format needs. Auto-approval needs a passing, signed verdict from each of them, bound to the pinned digest |
| Human rejections | Once a person rejects a version, policy never auto-approves it again until a person approves it |
| Promotion | Promotion moves an approved version to the next feed in one action, re-checking the target feed's release-age gate and policy (ADR 0007) |
| Expiry | Approvals expire (prod and staging 365 days, sandbox 30 by default); an approver can only shorten that. Renewal requests are filed before expiry |
| Revocation | Approvers of every feed a version is in, or the revoker group, can revoke; a reason is required and the version leaves every feed at once |
| Break-glass | For incidents: fast, flagged, notified and audited, and still approved by someone other than the requester |
| Pipelines | CI pipelines may request, check and read, never approve, promote or revoke. Requests from pipelines for protected feeds need a protected Git ref |
| Monitoring | Approved versions are re-checked; a new finding notifies, and per-feed settings can revoke automatically after a grace period |

## Security

| Topic | Decision |
|---|---|
| Scan isolation | Checks run in separate workers with a restricted database role and no access to approvals (ADR 0006) |
| Signed verdicts | Workers sign each verdict with Ed25519, bound to the version and digest; unsigned or mismatched verdicts count as errors |
| Upstream verification | npm registry signatures, Terraform SHA256SUMS and GPG signatures, the Go checksum database, Helm provenance files (when a keyring is configured) and publisher checksums for raw files are verified at fetch |
| Upstream access | Upstream fetches refuse private, loopback and metadata addresses unless allowed, and never downgrade to plain HTTP |
| Audit log | Hash-chained (`hash = SHA-256(prev_hash ‖ RFC 8785 JSON)`), append-only for the runtime role, and anchored to S3 Object Lock; `yardlock audit verify` checks it (ADR 0005) |
| Errors | API errors carry a fixed message, a stable code and a request id; details are only logged |
| Tool provenance | Every tool downloaded in build or CI is pinned by checksum and verified against its publisher's signature or provenance, failing closed |
| Release signing | Release images are built without cache in a separate job, signed by digest with keyless cosign and attested with an SBOM; CLI archives carry build provenance |

## Identity and access

| Topic | Decision |
|---|---|
| People | Sign-in with any OIDC provider or Google Workspace. Groups come from the identity provider, a static seed and admin assignments |
| Pipelines | GitLab CI job tokens and GitHub Actions OIDC tokens, no stored secrets |
| Scripts | API tokens, optionally with an expiry |
| Personal tokens | Signed-in users create their own expiring API tokens in the UI; a token acts as its owner with the owner's current groups, never a snapshot, and cannot create tokens or administer |
| Access | Every signed-in principal may read and request; groups add approve, revoke, audit and admin rights. Admins cannot change their own memberships |
| Sessions | Server-side sessions with a signed opaque cookie, idle and absolute timeouts, and group re-checks with the identity provider; CSRF protection by SameSite cookies plus a required header (ADR 0008) |
| Read access per feed | Not built: every signed-in principal can read every feed. To be revisited if feeds need to be confidential |

## Interfaces

| Topic | Decision |
|---|---|
| API | REST under `/api/v1`, described by `api/openapi.yaml`; tests validate every request and response against it |
| Coding agents | `yardlock mcp` lets agents check versions and file requests as the token's principal; no tool approves, rejects, promotes or revokes |
| Compliance reports | SBOM, usage and changes reports show what signed-in users can already see, so they need no audit group; the audit log itself does |
