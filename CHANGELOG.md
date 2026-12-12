# Changelog

All notable changes to Yardlock are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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

### Fixed

- Go client docs: `GOAUTH` takes the path of the credential program. `GOAUTH="command ..."` only worked where a
  `command` binary exists (macOS) and failed with 401 elsewhere.
- The vuln-db release artifact now includes the OSV Go database (only npm before), so the `osv` check can scan Go
  modules with the published database.

### Added

- Audit log export to CSV for evidence: `GET /audit/events?format=csv` with the usual filters, and an
  "Export as CSV" button on the Audit page with a period. Rows are oldest first and keep each event's hash and
  previous hash. The Audit page has a Rejections tab.

### Fixed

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
