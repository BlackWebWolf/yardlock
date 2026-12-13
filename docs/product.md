# Yardlock: product description

## In one sentence

Yardlock is a self-hosted gateway between your builds and public package registries that serves only the
dependency versions someone approved for that environment, pinned by content digest, with every decision
audited.

## The problem

Modern builds trust public registries implicitly. `npm install`, `terraform init` and `docker pull` fetch whatever
the registry says is the current version. When an upstream release is compromised (a hijacked maintainer account,
a leaked signing key, a poisoned release pipeline, or a tag moved to new content), the bad version reaches every
build that asks for it, usually within hours and before an advisory exists.

Lockfiles help, but only partly:
- they pin what you already have, not what the next `npm install` or `terraform init -upgrade` picks
- they are per repository, with nothing that says what the organisation allows
- they say nothing about who decided a version was acceptable, or why

What teams need is one place that answers *"may this exact artifact be used in production?"* before the build
gets it. The answer should come from people where it matters, and from policy where it doesn't.

## Who it is for

Three groups use Yardlock, and each asks a different question.

### Developers: "I need a package"
They want the dependency in their build today, without a ticket queue or guesswork.
- A blocked install fails with the client's native error plus a link to a request form. `yardlock why` explains
  the state of a version in each feed and gives the next step.
- One request can cover a single version or a whole lockfile, Dockerfile or Kubernetes manifest. It can come from
  the web UI, the CLI or a CI job, and `yardlock seed` and `yardlock diff` find what an existing repository uses.
- The policy auto-approves routine updates with clean scans, so only unusual versions wait for a person. A
  `sandbox` feed can approve almost everything for experiments.
- Coding agents use the same flow through `yardlock mcp`: they check before installing and file requests, and
  they cannot approve.

### Security: "I need to know what comes in, and have it reviewed"
They own the path from public registries into CI and production.
- Nothing enters a feed without a request. Each version is pinned by digest and checked in an isolated worker,
  and the checks' Ed25519-signed verdicts feed a policy written in YAML.
- Four-eyes review where the policy asks for it, with approvers set per feed.
- Notifications go to Slack or signed webhooks: "review needed" for approvers, one summary per request for the
  team, and critical alerts (upstream content changed for a pinned version, signing key changed) for security.
  See [notifications.md](notifications.md).
- Revocation removes a version from every feed at once. The blocked-pulls dashboard shows what builds tried to
  use, and shadow mode shows what enforcement would block before it is switched on.

### Compliance: "I need evidence, an inventory, and to know where a package is used"
They answer to auditors and to incident response ("are we affected by X?").
- **Evidence per version:** digest, requester and reason, scan verdicts, the deciding policy rule or approver,
  and dates. Approvals expire, so reviews are periodic.
- **Tamper-evident history:** the audit log is hash-chained (RFC 8785 canonical JSON) and its head is anchored to
  S3 Object Lock. `yardlock audit verify` checks it, and `/audit/export` streams it as JSON lines.
- **Inventory:** each feed is the list of versions that may be used in that environment. `yardlock sbom` exports
  it as a CycloneDX 1.6 SBOM, with purls, pinned digests and the approval evidence of each component.
- **Usage:** every pull is logged with the identity that made it (a GitLab project for CI job tokens, the token
  owner for API tokens), the feed and the time. `yardlock where-used` (also the package page and the MCP tool
  `where_used`) answers "which projects pulled lodash below 4.17.21 in the last 90 days".
- **Periodic review:** `yardlock changes` lists what was approved, promoted, rejected, revoked or expired in a
  feed over a period, as a table, JSON or CSV. See [compliance.md](compliance.md).

It suits organisations from a few dozen to a few hundred engineers who run their own infrastructure (Kubernetes,
PostgreSQL, S3) and prefer an open-source, self-hosted component they can read.

It is not a fit (yet) where most dependencies are PyPI, Maven or NuGet packages, which it does not serve, or where
one system must also host the organisation's own packages: Yardlock does not accept publishes, so it runs next to
an existing registry ([coexistence.md](coexistence.md)). Common questions are answered in the [FAQ](faq.md).

## What Yardlock does

### 1. Serves only approved versions
Clients point at a **feed** (`sandbox`, `staging`, `prod`, or your own) as if it were the registry. The feed's
metadata lists only approved versions, so semver ranges, `latest` and tags can only resolve to approved
content. Anything else gets the client's native "not found", plus a link to request it.

### 2. Pins every artifact by content
The first fetch of a version records its digest and keeps the bytes in content-addressed storage. Afterwards
Yardlock serves only those bytes. If upstream later serves something different for the same version, it is
refused and raised as an alert. Upstream signatures are verified where the ecosystem has them (npm registry
signatures, Terraform provider GPG signatures).

### 3. Turns "can I use this?" into a fast, auditable request
Anyone can request a version, or a whole lockfile, Dockerfile or Kubernetes manifest at once, from the web UI,
the CLI or a CI job. Each request is:
1. fetched and pinned,
2. checked in an isolated scan worker (integrity, vulnerabilities, malware heuristics, end-of-life software, plus
   any command-line check you add),
3. evaluated by policy, which auto-approves, holds until the release is old enough, sends to review or rejects,
4. decided by a human where the policy says so. The requester can never approve their own request.

### 4. Moves versions through environments
Feeds form a chain, `sandbox` → `staging` → `prod`. A request names a **target**, by default the end of the chain,
and is decided feed by feed: each feed's own rules (release age, scans, auto-approve) and approvers decide its step,
and no feed is skipped. Approving a step is the promotion into that feed. Approvers can also **promote** an approved
version into the next feed in one action, and a feed can promote automatically after a minimum time in the source
feed; the target feed's own rules are checked again. CI only asks: pipelines request, never approve or promote. Approvals **expire**, and a
version can be **revoked** at any time, which removes it from every feed at once.

#### Approved, then vulnerable

Approved versions are re-scanned on a schedule (`YARDLOCK_RECHECK_HOUR`, `YARDLOCK_RECHECK_INTERVAL`, default once a
day). Each feed's `monitor` setting in the feeds file decides what a re-scan that finds something new does:

```yaml
monitor: {notify_at: high, revoke_at: critical, revoke_after: 72h}   # defaults: high, none, 0
```

- **New** means new for that feed: an advisory or rule id that no trusted verdict finished at or before the version's
  approval in the feed reported. What a person (or the policy) approved with is never raised again. Each new id is
  tracked once per version and feed: notified once, revoked once, never nightly. A finding whose severity rises is
  judged again at the new severity.
- **notify_at** (`none`, `low`, `medium`, `high`, `critical`): send `version.vulnerable` naming the package, version,
  feed, its approver groups, the new ids with severity, and the CI projects and tokens that pulled it from the feed in
  the last 90 days.
- **revoke_at**: revoke the version in that feed as `system:monitor`, with a reason naming the findings and
  `monitor.revoke_at`, and a `version.revoked` notification. When the feed is the version's only active feed the
  version is revoked (terminal); otherwise only that feed's approval closes. `none` (the default) never revokes,
  because revoking breaks builds.
- **revoke_after**: notify first and schedule the revocation; it happens when the window ends unless an approver of
  the feed accepted the finding (`yardlock accept-risk <version-id> --feed F --finding ID --reason TEXT`, audited
  as `finding.accept`). An accepted finding is never notified or revoked for again in that feed.
- **Shadow-mode feeds** never revoke: they log and notify "would revoke".

`yardlock why` and `yardlock status` show a pending revocation with its deadline and the accepted findings;
`GET /versions/{id}/monitor` lists everything the monitor found. The audit log records `version.vulnerable` (with the
action taken), `decision.revoke`, `feed.revoke`, `finding.accept` and `monitor.revoke_cancelled` (a feed switched
to shadow or raised its threshold before the deadline).

### 5. Keeps evidence
Every request, scan verdict, decision, promotion, revocation and admin change is written to an append-only,
hash-chained audit log. Its head can be anchored to write-once object storage. `yardlock audit verify` proves the
history is intact.

## Principles

- **Fail closed.** Unknown, unscanned, unsigned or mismatched means not served and not auto-approved.
- **Approve content, not names.** Approval is bound to a digest. Tags and version strings are aliases that can
  move; the approval does not move with them.
- **Native clients, no plugins.** npm, Terraform, Docker and the go command work with standard configuration.
  Yardlock speaks their protocols.
- **Policy decides the routine, people decide the rest.** Patch updates with clean scans should not need a
  meeting; a new major in production should get a human look.
- **Adopt without breaking builds.** Shadow mode serves everything while recording what enforcement would block,
  so teams can seed approvals before they switch.
- **Small, readable footprint.** One Go binary, PostgreSQL and S3. No proprietary services.

## Core concepts

| Concept | Meaning |
|---|---|
| Upstream | Where artifacts come from: registry.npmjs.org, registry.terraform.io, Docker Hub, ghcr.io and other allow-listed OCI registries, HTTPS release URLs, configured Helm chart repositories. |
| Package | A named artifact in one format: `hashicorp/aws`, `lodash`, `docker.io/library/alpine`. |
| Version | One immutable release, pinned by content digest at first fetch. For images, the digest is the version and tags are aliases. |
| Feed | A named view with its own approvers, release-age gate, default expiry and mode (enforce or shadow). Clients point at a feed. |
| Request | Asks to approve one or more versions into one or more feeds. Carries requester, reason, scan results and per-item decisions. Kinds: normal, seed, break-glass. |
| Check | A scanner that produces a signed verdict for one digest: integrity, vulnerability (Trivy, Grype, OSV-Scanner), malware (npm heuristics), end-of-life, or an external command. |
| Policy | YAML rules that map feed, version bump, release age and scan results to auto-approve, hold, review or reject, plus which checks each format requires. |
| Promotion | Moving an approved version from one feed to the next along `promotes_from`. |

## Version lifecycle

```
discovered → requested → quarantined (fetching, scanning) → approved | needs_review | rejected
needs_review → approved | rejected
approved → expired | revoked
rejected, expired → requested (a new request starts a fresh scan and review; a rejected version whose verdicts are
under 24 hours old, trusted and error-free is re-evaluated on those verdicts without a rescan)
```

Only approved, unexpired, unrevoked versions appear in a feed's metadata or can be downloaded from it.

## Formats

| Format | Client configuration | Protocol | Status |
|---|---|---|---|
| npm | `registry=` in `.npmrc` (or per scope) | npm registry metadata and tarballs; registry signatures verified | available |
| Terraform / OpenTofu providers | `provider_installation { network_mirror }` | provider network mirror protocol; SHA256SUMS and GPG verified | available |
| Docker / OCI images | image name `<host>/<feed>/<image>` | OCI Distribution / Docker Registry v2 with token auth | available |
| Terraform / OpenTofu modules | CLI `host` block pointing `modules.v1` at a feed | module registry protocol; archive pinned by digest, GitHub commit recorded | available |
| Raw binaries | HTTPS URL with an expected checksum | publisher checksum or signature | available |
| Go modules | `GOPROXY=https://<host>/<feed>/go` | GOPROXY protocol; zip and go.mod hashes verified against the checksum database | available |
| Helm charts | `helm repo add <alias> <host>/<feed>/helm/<alias>`, or `oci://<host>/<feed>/<registry>/<chart>` | chart repository `index.yaml` (digest, optional `.prov` signature) and OCI charts | available |
| PyPI, Composer, Maven | | | later |

An optional default OCI feed lets the Docker daemon's `registry-mirrors` setting (and containerd's `hosts.toml`)
work without rewriting image names; see [docs/clients/docker.md](clients/docker.md).

## Non-goals

- **Hosting private packages.** Yardlock does not accept `npm publish` or `docker push`. Keep internal packages in
  your existing registry and route public scopes and images through Yardlock.
- **Being a vulnerability database.** It runs established open-source scanners offline and uses their verdicts as
  evidence for a decision.
- **Speed caching as a goal.** Artifacts are served from its own storage, but the purpose is control and evidence.

## Architecture

```
clients ──► gateway (stateless, N replicas) ──► PostgreSQL: catalog, requests, audit log, job queue (River)
              │  format adapters + metadata filter               ▲
              │  REST API + web UI + auth (OIDC, CI JWT, tokens)  │
              ▼                                                   │
           S3-compatible store: quarantine/ and approved/ blobs   │
              ▲                                                   │
jobs worker ──┘ fetch, pin, promote, expire, schedule ────────────┤
scan worker ─── isolated; restricted DB role; signs verdicts ─────┘
```

- **Gateway:** serves client protocols and the API/UI. It holds no state beyond caches.
- **Jobs worker:** fetches and pins upstream artifacts, copies approved blobs, runs promotions, expiry and
  scheduled re-checks.
- **Scan worker:** runs checks in a sandbox with a database role that can only record verdicts. Verdicts are
  Ed25519-signed and bound to the digest.
- **Configuration:** feeds and policy are YAML files (kept in Git, applied idempotently). People sign in with
  OIDC or Google Workspace; pipelines use GitLab CI job tokens; scripts use API tokens.

Design decisions are recorded in [adr/](adr/); deployment guides are in [deploy/](deploy/).
