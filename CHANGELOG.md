# Changelog

All notable changes to Yardlock are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- OpenTelemetry metrics and traces for every process. Metrics are served on `/metrics` as before and pushed over
  OTLP/HTTP when `OTEL_EXPORTER_OTLP_ENDPOINT` is set, so Prometheus/Grafana, Datadog and any OTLP backend work.
  New metrics cover scan and per-check duration (with timeouts and failures), artifact size, job run time, queue wait
  and backlog age, upstream fetch time and bytes, pulls served and refused per feed, policy outcomes and the rules
  behind them, time from request to decision, the review backlog per feed, approvals about to expire, policy reloads
  and database pool saturation. The workers now trace every job and check, and log lines carry `trace_id`. The chart
  ships the alerts (`metrics.prometheusRule`), scrapes the workers too (`metrics.serviceMonitor`), and configures OTLP
  push (`telemetry.otlp`, with `networkPolicy.otlp` egress). See [docs/observability.md](docs/observability.md).

### Changed

- Requests target the whole promotion chain and approvers promote. A request names a target feed (`target` in
  `POST /requests`, `yardlock request --target`, a Target field in the request form); by default it is the end of the
  chain the named feed leads to, normally prod. The request is decided in the head of the chain first and then advances
  feed by feed: each feed's policy (release-age gate, scans, auto-approve) and approvers decide its step, approving a
  step is the promotion into that feed, and no feed is skipped. This closes the gap where a request for prod skipped
  staging. The request page shows the chain per version (for example sandbox approved, staging held until a date,
  prod waiting for prod approvers); the approvals queue lists each step under its feed. Four-eyes holds on every step.
  `yardlock promote` stays the approvers' tool and also takes `--format/--package/--version`. Seed plans state their
  target (`yardlock seed --target`).
- CI only asks. Pipelines may request, diff, explain and read; promote and every decision return 403. A pipeline
  request whose chain reaches a `require_protected_ref` feed (staging, prod) needs a protected ref, for every request
  kind; merge-request pipelines may request sandbox-only targets. The GitLab job token's `user_email` is recorded as an
  origin requester, so the person who triggered the pipeline cannot approve its request.

  **Upgrade notes.** Migration 0021 adds `requests.target_feed` and `request_items.feed`; requests filed before it keep
  their old meaning (decided in all their feeds at once). Behaviour changes for clients:
  - `feeds: ["sandbox"]` (or `--feed sandbox`) without a target now means "through the chain to prod". Ask for
    `target: "sandbox"` (`--target sandbox`) to stop in sandbox; the same goes for staging-only tools.
  - A request for prod now passes sandbox and staging first. Approvers of those feeds decide their steps unless the
    policy auto-approves them; check that every feed has approver groups.
  - Pipelines lose promote and approve: remove approver groups from `YARDLOCK_CI_JWT_GROUPS` and move promotion jobs
    to people or `promotion_mode: auto`. Unprotected-ref pipelines that requested into staging or prod get 403
    `protected_ref_required`; give them `--target sandbox` or run them on protected refs.
- `trivy-config` no longer fails a Helm chart by default (`YARDLOCK_TRIVY_CONFIG_FAIL_SEVERITY` default `none`, was
  `critical`). A fail rejects the version and no approver can override it, so operator charts such as cert-manager
  (RBAC on secrets and webhooks) could never be approved. High and critical findings still warn and send the chart to
  review. Set `critical` to restore the old behaviour.
- `npm-heuristics` no longer sends mainstream packages to review. It compares every code rule with the previous
  approved version of the package (read from the scan worker's catalog and quarantine store; this comparison was never
  wired before): behaviour already there is reported as `npm-<rule>-existing` at low or info ("present in 1.2.0"),
  only new behaviour keeps its severity ("new in this version"). TypeScript declaration files are not scanned,
  `//` comment lines are skipped, `exec(`/`spawn(` count towards `base64-exec` only in files that mention
  `child_process` or `cross-spawn` (elsewhere it is mostly `RegExp.exec`), and on minified lines the base64 decode
  must be within 256 bytes of the call. `@types/<name>` is never scope confusion, and scope confusion on other
  scopes (`@testing-library/react`) is now `typosquat-near` (medium). `safer-buffer`, `object.assign`, `parse5` and
  `esquery` joined the popular-package list. Fixes high findings on `@types/*`, `@types/node`, `safer-buffer`,
  `core-js` and `protobufjs`.
- A version a person rejected is never auto-approved again. When the latest decision a person (user or token, any
  feed) took on a version is a reject, every policy run sends it to review with the new invariant
  `invariant:human-rejected` ("auto-approve blocked: rejected by <who> on <date> (<reason>)"), whether its verdicts
  are reused or it is scanned again, after a hold, and in the promotion gate (a promotion files a review in the target
  feed). Rejections by policy, a failing scan or the pipeline do not count; a later approval or promotion by a person
  clears it. Before, a clean version a person had rejected could be auto-approved by the next request for a feed
  whose policy auto-approves.
- A person can no longer approve a version no check has reported on since it was requested (typically after a scan
  timeout): `POST /requests/{id}/decision` answers 409 `scans_missing`. Set `override_scans: true`
  (`yardlock approve --override-scans`, a checkbox in the web decision dialog) to approve anyway; the decision's audit
  event records `override_scans: true`. Before, a timed-out item looked like any other review and was approved
  without any check having run.

  **Upgrade notes.** Migration 0023 adds `versions.requested_at`; versions last requested before it count every
  verdict they have, as before. Scripts that approve right after a scan timeout get 409 `scans_missing` (CLI exit 6)
  until results arrive or they pass the override.

### Fixed

- Go client docs: `GOAUTH` takes the path of the credential program. `GOAUTH="command ..."` only worked where a
  `command` binary exists (macOS) and failed with 401 elsewhere.
- The vuln-db release artifact now includes the OSV Go database (only npm before), so the `osv` check can scan Go
  modules with the published database.
- Scanning a multi-arch image whose platforms share a layer or config blob failed with `open
  .../image/blobs/sha256/...: file exists` (`trivy`/`grype` = error, the version waited for a human). The index lists
  the blobs of every child; staging now writes each blob once, through a temporary file and a rename.
- A `400 invalid` API answer said only `invalid request`; the reason was in the gateway log alone. The body's
  `message` now carries the validation reason (`invalid request: invalid repository name "node"`), and the CLI
  prints it. Other errors keep their fixed messages.
- `yardlock request Dockerfile` refused a `FROM <yardlock host>/<feed>/<image>@sha256:...` (the Yardlock host was
  taken for an upstream registry), and `yardlock request pkg oci node 22-alpine` refused the short name. OCI names in
  requests and parsed files are now mapped to the upstream name like a pull (`node` -> `docker.io/library/node`,
  `<yardlock host>/<feed>/` dropped; the host is the public URL host, the request's host or the CLI's `--url` host).
- A new request for a rejected version waited in the scan queue again: re-entering `requested` made its verdicts
  stale. When the version's newest verdicts are trusted, error-free and under 24 hours old (`VerdictReuseWindow`),
  policy now runs on them at once: a version rejected for a failing scan is rejected again immediately, a
  human-rejected clean one goes straight back to review. Error or older verdicts are scanned again. Revoked versions
  were already refused at once; approved versions were never rescanned.
- A pull without credentials (a node pulling `docker.io/library/nginx` through a mirror, no default feed) got a bare
  `401 authentication required`. The 401 and `WWW-Authenticate` challenge stay; `errors[0].message` of the
  resource and of the token endpoint now names the `<host>/<feed>/<repository>` convention and that a token is needed
  (`docker login`, `imagePullSecret`).
- A second request for a version already in review stayed `scanning` for ever: no scan was queued and policy never
  ran for its item. Policy now evaluates the new item in its own feed (or chain step) on the version's current
  verdicts; usually it joins the open review (outcome needs_review, request in review, `request.needs_review` sent),
  and a feed whose policy auto-approves approves it there.
- Scan results that arrive after the scan timeout now re-run policy for the items that went to review with "scan did
  not finish in time" (`pipeline.scan-timeout`): they are auto-approved, rejected on a failing scan, or stay in review
  with the real reasons. A request joining such a review waits for the same results.
- `request.completed` was not sent when a promotion (`yardlock promote`, the web promote action or auto promotion)
  settled the last step of a chain request, nor when a held item was approved once its release-age gate passed. Both
  now send it like the other completion paths.
- `YARDLOCK_RECHECK_HOUR=0` ran the re-scan at 02:00; midnight is now honoured.
- `feeds apply` failed (`null value in column "approver_groups"`) when it changed a feed whose file says
  `approver_groups: []`; it now stores the empty list.

### Added

- Continuous monitoring of approved versions. Re-scans compare each trusted verdict with what the version carried
  when it was approved in each feed; an advisory or rule id no verdict at or before that approval reported is new, and
  each new id fires once per version and feed (no nightly repeats; a severity increase is judged again). A feed's
  `monitor` block in the feeds file decides what happens: `notify_at` (default `high`) sends `version.vulnerable`
  with the findings, approver groups and the clients that pulled the version from the feed; `revoke_at` (default
  `none`, opt-in because it breaks builds) revokes the version in that feed as `system:monitor` with a reason naming
  the findings and `monitor.revoke_at`, plus `version.revoked`; `revoke_after` (e.g. `72h`) notifies first and
  revokes when the window ends unless an approver accepted the finding. Shadow-mode feeds only report "would revoke".
  The version becomes revoked (terminal) only when the revoked feeds were all its active feeds; otherwise those feed
  approvals close. Approvers accept a finding per version and feed with `yardlock accept-risk <version-id> --feed F
  --finding ID --reason TEXT` or `POST /versions/{id}/accepted-findings` (audited `finding.accept`); `why` and
  `status` show pending revocations with their deadline and the accepted findings, `GET /versions/{id}/monitor`
  lists everything, `GET /feeds` carries `monitor`. The re-scan cadence is `YARDLOCK_RECHECK_INTERVAL` (default
  `24h`, a divisor of 24h or whole days) on a grid through `YARDLOCK_RECHECK_HOUR`; chart
  `config.schedule.recheckInterval`. See [docs/product.md](docs/product.md#approved-then-vulnerable).

  **Upgrade notes.** Migration 0024 adds `feeds.monitor_notify_at` (`high`), `monitor_revoke_at` (`none`),
  `monitor_revoke_after` (0), `scan_runs.monitored_at` and the `monitor_findings` and `accepted_findings` tables;
  existing scan runs are marked as already monitored. Every feed starts notifying at high, which is new traffic on
  your sinks: route `version.vulnerable` (critical when a critical finding is new) or set `monitor: {notify_at:
  none}`. The next re-scan after the upgrade reports findings that appeared after approval but before the upgrade,
  once. A feeds file without `monitor` resets a feed to the defaults on `feeds apply`, like the other keys. Run
  `yardlock migrate` before the new jobs worker; no role changes (gateway and jobs already hold DML on all tables).

- GitHub Actions OIDC for pipeline auth. Workflows authenticate with their OIDC token (`permissions: id-token:
  write`), verified against the issuer's JWKS with the audience in `YARDLOCK_GITHUB_OIDC_AUDIENCE`; only owners and
  repositories in `YARDLOCK_GITHUB_OIDC_REPOSITORIES` (optional `:id` pins) are accepted. Workflows are pipelines like
  GitLab jobs: they request, diff, explain and read, and never promote or decide. GitHub issues no `ref_protected`
  claim, so protection comes from `YARDLOCK_GITHUB_OIDC_PROTECTED_REFS` and `YARDLOCK_GITHUB_OIDC_PROTECTED_ENVIRONMENTS`
  (the ref list does not apply to `pull_request_target` or `workflow_run` runs); with neither set no workflow is
  protected. The run's `actor` is
  recorded as origin requester `github:<login>`, and as `email:<address>` when `YARDLOCK_GITHUB_OIDC_ACTOR_EMAILS` maps
  the login, which keeps that person from approving the request. Chart: `config.githubOidc`. See
  [docs/clients/terraform.md](docs/clients/terraform.md#github-actions).
- CLI: `request`, `status` and `why` take `--exit-code` (8 while undecided, 9 when decided and not installable, 0
  only when approved) and `--wait[=DURATION]` (poll until decided, default timeout 30m, exit 8 on timeout). Without
  the flags the exit codes are unchanged. See [docs/cli.md](docs/cli.md), which also documents the `--json` shapes.
- CLI: `yardlock setup <npm|go|terraform|helm|docker|containerd|all> --feed F` prints the client configuration
  of docs/clients for the server; `--write` writes npmrc, terraformrc and the `GOAUTH` helper into
  `~/.config/yardlock` (0600/0700) and prints the exports. The token is never printed (`${YARDLOCK_TOKEN}`
  references). `--ca` covers a CA that is not publicly trusted, including the macOS keychain command for Go,
  Terraform and Helm. The Go docs' helper moved to `~/.config/yardlock/goauth`.
- Local stack: `.state/sinks.json` (optional) is mounted on gateway and jobs as `YARDLOCK_NOTIFY_SINKS_FILE`, with
  `host.docker.internal` mapped for receivers on the host. `YARDLOCK_LOCAL_FEEDS` replaces the feeds file, and
  `YARDLOCK_LOCAL_POLICY` is now honoured by the scripts (it was overwritten by the profile's policy).
- Local stack: users added to `users.json` (and changed groups) reach an existing stack on the next `make local-up`
  through `devidp sync-users`, keeping existing passwords and tokens; stacks created before `frank` and `grace`
  existed get their API tokens. alice is in `yardlock-seeders`, for demos of the policy seed gate.
- Local stack: optional upstream registry (`registry:2`, compose profile `upstream`, `upstream.localhost` in
  `YARDLOCK_OCI_ENDPOINTS`) to move a tag upstream in demos. docs/runbooks/local.md covers containers, `docker build`
  and kind reaching the stack.
- CLI: `status --findings` lists every finding (check, rule id, severity, location, title).
- CLI: `export --format json` adds `tags` (OCI tags and other aliases) next to the digest.
- MCP `check_version` adds `decided` and `next_action` (`install`, `wait_for_decision`, `request`,
  `pick_another_version`); `state` and `installable` are unchanged.
- Audit log export to CSV for evidence: `GET /audit/events?format=csv` with the usual filters, and an
  "Export as CSV" button on the Audit page with a period. Rows are oldest first and keep each event's hash and
  previous hash. The Audit page has a Rejections tab.
- Scan lanes: versions of at least `YARDLOCK_SCAN_LARGE_MIN_SIZE` (default 64Mi) or of a format in
  `YARDLOCK_SCAN_LARGE_FORMATS` (default `oci,helm`) scan in a second River queue, `scan_large`, with
  `YARDLOCK_SCAN_LARGE_CONCURRENCY` (default 1) of the worker's `YARDLOCK_SCAN_CONCURRENCY` slots, so a provider
  archive or multi-arch image no longer holds up npm and lockfile scans for tens of minutes. Total concurrency is
  unchanged. Chart: `config.scan.largeConcurrency`, `largeMinSize`, `largeFormats`; the KEDA query counts both
  lanes. Upgrade: `yardlock migrate` widens the scan role's row-level security to both queues (the scan worker
  refuses to start until it has); with DBA-managed roles apply the new `migrate --print-roles` SQL first.
- Feed mode without a restart: a feed's `mode` (shadow/enforce) is stored with the feed (migration 0022), set by
  `yardlock feeds apply` and picked up by running gateways within `YARDLOCK_FEED_WATCH_INTERVAL`; the change is
  audited as `feed.update` (`mode` before/after). Stored mode wins over `YARDLOCK_FEED_MODES`, which still covers
  feeds whose file sets no mode. `yardlock feeds show` prints the mode.
- Anonymous OCI pull scoped to networks: `YARDLOCK_OCI_ANONYMOUS_PULL_CIDRS` (Helm `config.oci.anonymousPullCIDRs`)
  gives clients from the node subnets pull tokens without credentials, valid only from that network, so containerd
  `hosts.toml` mirrors work without an imagePullSecret per namespace; `YARDLOCK_OCI_ANONYMOUS_PULL_FEEDS` limits
  anonymous pulls (either kind) to some feeds. The client address honours `X-Forwarded-For` only from
  `YARDLOCK_TRUSTED_PROXIES`; forwarded requests from other peers are never anonymous. Off by default.
- Chart: `config.scan.settings` sets check settings (e.g. `TRIVY_CONFIG_FAIL_SEVERITY`) on the scan worker, which
  `config.extraEnv` never reached; keys are checked against the settings the built-in checks declare. `worker.extraEnv`
  adds other variables to the scan worker only (e.g. `HTTPS_PROXY` for an external check's `env` allow-list) and
  refuses `YARDLOCK_*` names.

### Fixed

- OCI pulls with a token are logged with the token's subject (`yardlock where-used`, the package "Used by" card);
  they were recorded without a client. Network-scoped anonymous pulls are logged as `anonymous:<cidr>`.
- A gateway no longer refuses to start when the database holds a feed its `YARDLOCK_FEEDS_FILE` does not list (for
  example one added with `yardlock feeds apply`): the feed is kept and a warning logged. `feeds apply` still needs
  `--prune` to remove feeds.
- The Audit page's Revocations tab was always empty: it filtered on `version.revoked`, a notification name,
  instead of the audit action `decision.revoke`. Approvals now filter on `decision.approve` (one row per
  decision, not one per feed). A test keeps the tabs on actions the server writes.

## [0.2.0] - 2026-12-12

### Added

- Compliance reports (see `docs/compliance.md`):
  - `yardlock sbom --feed prod` and `GET /feeds/{feed}/sbom` export what a feed allows as a CycloneDX 1.6 SBOM,
    with package URLs, pinned digests and the approval evidence of each component.
  - `yardlock where-used` and `GET /packages/{format}/{name}/usage` show which CI projects and tokens pulled a
    package, by version (exact or semver range) and feed. The package page has a "Used by" card, and the MCP
    server a `where_used` tool.
  - `yardlock changes` and `GET /feeds/{feed}/changes` list what was approved, promoted, rejected, revoked or
    expired in a feed over a period, as a table, JSON or CSV. The web UI has a Reports page with both downloads.
  - The pull log records a readable client name (the GitLab project path for CI job tokens), and OCI pulls now
    record the client too. Migration 0020.

- `make try` starts a local stack from the released images in about five minutes. It uses the lite check set, so
  no vulnerability databases are downloaded. `make try-shell` opens a client shell set up as a requester, with a
  guided blocked → request → approved → install walkthrough.
- `yardlock mcp` is an MCP server for coding agents such as Claude Code. Agents can check a version, list approved
  versions, check a lockfile, search packages, and file requests with a reason. They can never approve, reject,
  promote or revoke. `--read-only` removes the request tool.
- npm versions and configured raw tools can be requested before any client has downloaded them, from the CLI,
  the web form or an agent. Before, such a request failed with a 404.
- Configured raw tools are listed in the catalog at gateway start, so search, the UI and agents find them before
  the first download.
- Go modules (format `go`) over the GOPROXY protocol: zip and go.mod hashes are verified against the checksum
  database (`YARDLOCK_GO_SUMDB`), `osv` checks Go vulnerabilities, and `go.sum`/`go.mod` are supported lockfiles. See
  `docs/clients/go.md`. Migration 0017.
- Terraform/OpenTofu modules (format `terraform-module`) over the module registry protocol: only approved
  versions are listed, archives are pinned and served from Yardlock, GitHub sources are fetched as codeload tarballs
  with the commit recorded, and a re-tagged upstream source is reported but never served. See
  `docs/clients/terraform.md`. Migration 0019.
- Helm charts (`helm` format): classic chart repositories under `/<feed>/helm/<alias>` (configured with
  `YARDLOCK_HELM_REPOSITORIES`) and OCI charts through the registry routes. Index digests are verified and `.prov`
  signatures too when `YARDLOCK_HELM_KEYRING_FILE` is set. New checks: `trivy-config` (chart misconfigurations)
  and `helm-images` (images a chart deploys). `Chart.lock` is a supported lockfile. See `docs/clients/helm.md`.

### Changed

- The new formats `go`, `terraform-module` and `helm` are off by default: `YARDLOCK_FORMATS` and the chart's
  `config.formats` stay `terraform,npm,oci,raw`, so an existing policy file keeps loading after the upgrade. A policy
  now needs a `required_scanners` entry only for the enabled formats. Enabling a format without its entry stops the
  gateway and jobs with an error that names the format and the line to add, and a version of a format without an entry
  never auto-approves. To enable a format, add its entry to the policy first, then add the format (see
  `docs/runbooks/upgrade.md`). The chart reads the Secret `yardlock-terraform-module` only when `terraform-module` is
  enabled, and treats it as optional. Migrations 0017 to 0019 only widen the format and provenance constraints.
- The local stack configures `jq` as an example raw tool, and the tools file is now documented in
  `docs/clients/raw.md`.

## [0.1.1] - 2026-12-12

### Security

- npm: the metadata of a pinned version (dependencies, scripts, `bin`) stays as it was first fetched. Before, a
  later upstream fetch could silently replace it for an approved version. The original entry keeps being served,
  and an upstream change is recorded as `version.metadata_changed` in the audit log.
- Promotion reviews refuse the people who requested or promoted the version in the source feed as deciders, so
  a requester can no longer approve their own version into another feed through auto-promotion.
- The scan worker gets a read-only view of `quarantine/` only.

### Added

- Blob downloads support HTTP `Range` requests on both filesystem and S3 storage.
- Optional presigned redirects for OCI blob downloads (`YARDLOCK_OCI_PRESIGN_TTL`, Helm `config.oci.presignTTL`;
  off by default, S3 only).

### Changed

- A sign-in provider whose client secret file is missing or empty is skipped with a warning instead of
  stopping the gateway. Startup still fails if no sign-in method is left. The chart's provider Secret volume is
  optional.
- Rewritten README and product description.

### Fixed

- Large blob downloads (OCI layers, archives) are no longer cut off by the request timeout. Blob responses use
  an idle timeout that is extended on every write.
- The blob storage readiness check no longer fails for roles that cannot list the bucket. Chart readiness probes
  have a 5 s timeout.
- Helm: the migrate hook runs under its own ServiceAccount, so a fresh install no longer fails to start the
  migration Job.

## [0.1.0] - 2026-12-12

First public release.

### Added

- Approval-gated feeds for npm, Terraform and OpenTofu providers, Docker/OCI images and raw binaries. Clients
  only see versions approved for their feed, pinned by content digest on first fetch.
- Requests for single versions or whole lockfiles, Dockerfiles and Kubernetes manifests from the web UI, the
  `yardlock` CLI or CI. Policy as YAML: auto-approve, hold by release age, review or reject. Four-eyes approval,
  expiry, revocation, promotion between feeds, break-glass requests and shadow mode.
- Upstream signature verification (npm registry signatures, Terraform provider GPG signatures). Scans run in
  isolated workers with Ed25519-signed verdicts. Built-in checks cover integrity, vulnerabilities (Trivy, Grype,
  OSV-Scanner), npm malware heuristics and end-of-life detection, and external SARIF, CycloneDX VEX or OSV checks
  can be added.
- Hash-chained audit log anchored to S3 Object Lock, with `yardlock audit verify`.
- OIDC and Google sign-in, GitLab CI job tokens, API tokens, and users and groups with per-feed grants.
- Web UI with approval queue, package pages, dashboards, audit search and keyboard shortcuts.
- Helm chart with NetworkPolicies, a separate scanner image and in-cluster vulnerability database refresh, plus
  a Docker Compose local stack. Release images are multi-arch, signed with cosign and carry SBOM attestations.

[Unreleased]: https://github.com/BlackWebWolf/yardlock/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/BlackWebWolf/yardlock/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/BlackWebWolf/yardlock/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/BlackWebWolf/yardlock/releases/tag/v0.1.0
