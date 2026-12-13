# Gaps (review 2026-12-12)

Findings of a review across three axes: (1) delivering the promised value as an Artifactory replacement,
(2) readability and usability for humans, (3) open-source readiness. Each item has an ID, priority, evidence
(file:line as of commit `b62c4b9`), the fix and acceptance criteria. Line numbers may drift; re-locate by symbol.

Priority: **P0** breaks the product's promise or trust model; **P1** blocks real-world adoption or a public
release; **P2** important; **P3** nice to have.

Items in `docs/security/review-2026-12.md` that are still open (F08, F16–F19, F21, F22, F25, F27) are not
repeated here, except where release readiness depends on them (G-OSS-4).

---

## Messaging rules (apply to README, docs, release notes, commit messages)

Decided by the owner, 2026-12-12.
- Allowed: positioning Yardlock as an open-source **alternative** to Artifactory, Nexus and similar products, and
  naming them so people can find it ("an open-source alternative to Artifactory/Nexus for approval-gated
  dependencies").
- Not allowed: saying anything about other products is a problem, missing, limited, paywalled, expensive or
  worse. No feature-by-feature comparison tables against named products, no claims about their tiers or pricing.
- Describe the problem in terms of the threat (compromised upstream releases reaching builds automatically) and
  Yardlock's own behaviour, not in terms of other products' shortcomings.
- Scope statements are about Yardlock only ("Yardlock does not host private packages; pair it with your existing
  registry for those"), never "unlike X".
- In this file, "replacement" in section B means a team adopting Yardlock instead of another registry; it is
  internal wording, not public copy.

---

## A. Security / correctness

### G-SEC-1 (P0) Pinned npm metadata is overwritten by later upstream fetches
- Evidence:
  - `internal/formats/npm/tarball.go:165-176`: `FetchUpstream` records a `ProvNPMVersion` row on every call.
  - `internal/catalog/provenance.go:25`: inserts are `ON CONFLICT DO NOTHING`, so changed content becomes a new row.
  - `internal/formats/npm/pinned.go:47-51`: the serving side uses the newest row ("newest wins").
- Scenario:
  - Version X is approved in `prod` (enforce) and not in a shadow-mode feed.
  - Any authenticated client GETs that version's tarball through the shadow feed. The request goes through `serveShadow` to `FetchUpstream` (`tarball.go:315`).
  - The live upstream packument entry is stored as the newest row, so `prod` now serves upstream-modified `dependencies`/`scripts`/`bin` as if they were pinned.
  - `reportChange` stays silent.
  - Re-requesting after expiry or rejection (`internal/pipeline/fetch.go:72`) does the same.
- Fix:
  - Record `ProvNPMVersion` only when the version is first pinned (`res.Pinned`), or serve the oldest row.
  - Never call `FetchUpstream` from shadow mode for a version that already has files.
  - If live metadata differs from the pinned entry, emit `version.metadata_changed` and keep serving the pinned entry.
- Acceptance: an integration test approves X, changes the fake upstream entry, fetches X through a shadow feed and through a re-request, and asserts that `prod` still serves the original entry and that a `version.metadata_changed` event exists.

### G-SEC-2 (P1) Requester can approve own version into the promotion target via auto-promotion
- Evidence:
  - `internal/schedule/jobs.go:70-74`: auto-promotion runs with `Decider: core.SystemPrincipal`.
  - `internal/approval/promotion.go:215`: when the target policy does not auto-approve, the pending request it files has requester `system:policy`.
  - `internal/api/requests.go:428` and `internal/catalog/approval.go:49`: the self-approval check compares the decider only with that request's requester.
- Scenario:
  - A requests X for staging, and B approves it.
  - Auto-promotion files a prod review owned by `system:policy`.
  - A, who is a prod approver, approves it. X reaches prod with A as the only prod decider.
- Fix: carry the original requester(s) of the source approval onto the promotion request (e.g. an `origin_requesters` column), and refuse them as deciders in both the API and the catalog transaction.
- Acceptance: an integration test covers the scenario above and expects 409 `self_approval` for A, while another prod approver succeeds.

### G-SEC-3 (P2) OCI shadow mode never takes effect
- Done: the feed-mode router asks the OCI adapter for the feed (`FeedOf`: first element of the name, or the default
  feed); `TestOCIFeedModes` covers shadow serving, would-block records, `shadow-report` and an enforce feed.
- Evidence:
  - `internal/formats/oci/oci.go:95-99` mounts `/v2/*` with no `{feed}` path value.
  - `internal/app/feedmodes.go:41` reads `PathValue("feed")`, gets `""`, and always routes to enforce.
- Fix: in the feed-mode router, parse the feed from the first segment after `/v2/` (OCI names are `<feed>/<repo>`), or make the OCI adapter dispatch per-feed mode itself.
- Acceptance: with an OCI feed in shadow mode, pulling an unapproved image succeeds (or is recorded as would-block, per the shadow-mode runbook), and `shadow-report` lists it.

### G-SEC-4 (P3) Hold re-check evaluates the full verdict history
- Evidence:
  - `internal/schedule/hold.go:59` passes every stored verdict to `Policy.Evaluate`.
  - `internal/pipeline/evaluate.go:72-79` uses only the latest verdict per scanner.
- Effect: one historical `fail` or unsigned row forces reject/review forever. This fails safe but is wrong.
- Fix: reuse the pipeline's latest-per-scanner selection.
- Acceptance: a unit test shows an old `fail` followed by a newer `pass` lets the hold auto-approve.
- Done: the hold re-check and the pipeline share `core.FreshVerdicts` (newest run per scanner, finished after the version entered quarantine). `TestHoldUsesLatestVerdictPerScanner`.
- Done: hold verdicts are signature- and digest-checked exactly as the pipeline's (`core.TrustedVerdicts`, `Scheduler.VerifyScan`); an unsigned newer `pass` goes to review. `TestHoldIgnoresUnsignedVerdicts`.

---

## B. Value delivery (Artifactory replacement)

### G-VAL-1 (P0) Large blob downloads are cut at 60 s; OCI layers are proxied, not redirected
- Evidence:
  - `internal/server/server.go:88`: `middleware.Timeout(opts.RequestTimeout)` wraps every route.
  - `internal/config/config.go:337`: the default timeout is 60 s.
  - `internal/formats/oci/oci.go:52-53`: `WithPresign` is defined but never passed (`internal/app/adapters.go:~126`), so layers stream through `io.Copy` (`oci.go:658-689`).
  - There is no Range support.
- Fix:
  - Exempt blob/tarball/archive routes from the global timeout. Use per-route timeouts, or an idle/progress timeout instead of a total deadline.
  - Wire `oci.WithPresign(ttl)` when the blob store supports presigning, behind a config flag, since clients need network reach to S3.
  - Support `Range` on proxied blobs (S3 `GetObject` with Range).
- Acceptance:
  - An integration test pulls a 1 GiB layer through a throttled reader that takes longer than `REQUEST_TIMEOUT` and the pull succeeds.
  - A test pulls with presign on and receives a 307 to an `approved/` key.
  - A `Range` request returns 206.

### G-VAL-2 (P1) Docker `registry-mirrors` cannot work
- Done: `YARDLOCK_OCI_DEFAULT_FEED` (Helm `config.oci.defaultFeed`) serves names whose first element is not a feed from
  that feed as Docker Hub names; a feed name always wins; unset = unchanged. Mirror blocks land in `/stats/blocked`
  (`TestDefaultFeedMirror`). `daemon.json`/`hosts.toml` in `docs/clients/docker.md`. A real-daemon e2e is still open.
- Evidence:
  - `internal/formats/oci/oci.go:152` takes the feed from the first path segment, so `/v2/library/alpine/...` becomes feed `library` and returns `NAME_UNKNOWN`. The daemon then silently falls back to Docker Hub.
  - `docs/product.md:27` promises registry-mirrors.
- Fix: add an optional per-host default feed (e.g. `YARDLOCK_OCI_DEFAULT_FEED`, or a dedicated mirror hostname per feed). Requests whose first segment is not a known feed are served from the default feed as Docker Hub names. Document `daemon.json` and containerd `hosts.toml` setup in `docs/clients/docker.md`.
- Acceptance:
  - An e2e test with a real Docker daemon (or containerd) configured with the mirror pulls an approved image.
  - Pulling an unapproved one fails, and the failure is recorded in `/stats/blocked`.

### G-VAL-3 (P1) npm metadata depends on a live upstream
- Evidence:
  - `internal/formats/npm/adapter.go:160`: every packument request calls upstream, and an upstream error returns 502 even for fully approved packages.
  - `internal/formats/npm/client.go:109-111`: the only cache is in memory, per replica, 128 entries, cleared all at once.
- Fix: build the packument for approved versions from the stored pinned entries (G-SEC-1 makes these trustworthy) whenever upstream fails or times out. Optionally keep a shared last-good packument in Postgres or S3 with its ETag.
- Acceptance: an integration test approves versions, stops the fake upstream, and `npm install` of approved versions still succeeds.
- Done: when the upstream packument fails, the gateway serves the last packument this replica saw, else one built from the stored pinned entries of approved versions (dist-tags from catalog aliases, `latest` = highest approved). `TestPackumentServedWhenUpstreamDown` stops upstream and fetches packument plus tarballs. No shared last-good copy.

### G-VAL-4 (P1) No blob garbage collection or retention
- Evidence:
  - `internal/queue/queue.go:41-48` has no GC job kind.
  - `docs/adr/0002-content-addressed-blobs.md:21` says "Quarantine garbage collection is a later task".
  - Shadow mode, rejected versions and failed verifies grow the bucket without limit.
- Fix: a periodic `blob_gc` job. It deletes quarantine blobs not referenced by any non-rejected version after a grace period (use `Catalog.DigestReferenced`). Optionally it deletes approved blobs of versions that are expired or revoked everywhere, after a retention window, and audits each deletion.
- Acceptance:
  - An integration test: a rejected version's quarantine blob is gone after the grace period.
  - A shared digest is kept.
  - The run is audited.
  - There are metrics for bytes reclaimed.
- Done: `internal/blobgc` runs as the periodic `blob_gc` job in the jobs role (`YARDLOCK_BLOB_GC_ENABLED`, `_EVERY`, `_GRACE`, `_APPROVED_RETENTION`; chart `config.blobGC`, off by default). Quarantine blobs are deleted when unreferenced, or referenced only by versions rejected for longer than the grace; references count pins, files and provenance material. Approved/pending/expired/revoked versions keep their quarantine copy. Approved copies are collected only with a retention set. Each run that deletes or fails writes one `blob.gc` audit event with per-zone counts; metrics `yardlock_blob_gc_deleted_blobs_total`, `yardlock_blob_gc_reclaimed_bytes_total`, `yardlock_blob_gc_delete_errors_total`. Both blob backends list via `blob.Lister`. Integration test: `internal/blobgc/blobgc_integration_test.go`.

### G-VAL-5 (P1) Day-one adoption: no baseline import, mass re-approval yearly
- Evidence:
  - `core.RequestSeed` (`internal/core/types.go:212`) is never read by policy or pipeline code.
  - In prod/staging, bump kind `new` matches no auto rule (`examples/policy/standard.yaml`), so every package of an existing lockfile needs human review.
  - Expiry is 365 days, after which versions leave every feed.
- Fix:
  - Add a policy action or rule condition for `kind: seed` requests, e.g. auto-approve with integrity pass plus no critical findings, gated by a dedicated group or a one-time window.
  - Add a renewal flow: a job that re-files expiring versions as a batch request N days before expiry, so they can be extended in one action.
- Acceptance:
  - Seeding a 300-package lockfile into prod with the example policy yields auto-approvals for clean packages and review only for flagged ones.
  - Expiring versions appear in a renewal request 30 days before expiry.
- Done: policy rules match `when.kind`; a `seed` request counts as seed only when the feed's `feeds.<feed>.seed` gate (requester group recorded at filing and/or `until` date) admits it, so required checks, invariants and no self-approval still apply. `standard.yaml` ships a `seed-baseline` rule with a commented prod/staging gate. The jobs role files one open `renewal` request per feed for approvals expiring within `YARDLOCK_RENEWAL_WINDOW` (720h); approving an item extends the expiry to now + feed TTL without a fetch. Migration 0015 (`requests.requester_groups`, kind `renewal`). Tests: `TestSeedLockfileIntoProd` (50 packages, policy), `TestSeedIntoProd` (50 items through the pipeline), `TestRenewal`. ADR 0010 addendum.

### G-VAL-6 (P2) Terraform `h1:` hashes computed lazily per process
- Evidence: `internal/formats/terraform/h1.go:19-47` downloads every platform zip from S3 on the first `<version>.json` request and caches the result in memory.
- Fix: compute `h1:` at ingest (pipeline fetch) and store it as provenance or in a column; serve it from the catalog.
- Acceptance: after a gateway restart, `<version>.json` for a 14-platform provider answers in under 1 s with no S3 GETs.
- Done: the terraform fetch spools each archive to a temp file while it streams into quarantine and stores its `h1:` in the new `version_files.h1` column (migration `0016_version_file_h1.sql`; a provenance kind would need a blob GET to read back). `<version>.json` serves the stored hash. Files ingested earlier are hashed once from the approved or quarantine copy (blob GC keeps quarantine copies of live versions) and written back. `TestH1StoredAtIngest`: a fresh adapter serves `h1:` with no blob GETs, both after ingest and after the lazy write-back.

### G-VAL-7 (P2) Shadow mode re-downloads from upstream on every request
- Evidence: `internal/formats/npm/tarball.go:315` and `internal/formats/raw/adapter.go:230` call `FetchUpstream` on every unapproved tarball request. Terraform and OCI shadow fetches run inline under the request timeout (`terraform/upstream_ops.go:39`).
- Fix: serve already-pinned quarantine bytes when present; fetch once, single-flight across replicas (e.g. a Postgres advisory lock keyed by version).
- Acceptance: 10 concurrent shadow requests for one unapproved tarball cause exactly 1 upstream download.
- Done: raw shadow serves the pinned file while its blob exists (`TestShadowDownloadsOnce`: 10 concurrent requests, 1 download, then served with upstream down). npm and terraform shadow already served pinned files; OCI skips any blob already stored. Concurrent first fetches are single-flighted by G-VAL-8. Terraform/OCI shadow fetches still run inline under the request timeout.

### G-VAL-8 (P2) Thundering herd on first fetch
- Evidence: `internal/pinning/pinning.go:375`: the lock is per process only. `pinning.go:150` opens upstream even when a pin already exists, so a waiter downloads again after the lock is released.
- Fix: after acquiring the lock, check for an existing pin and blob first. Use a cross-replica lock (advisory lock) for first fetch.
- Acceptance: a concurrency test with 2 gateway instances and 20 requests does 1 upstream download.
- Done: `pinning.Fetch` takes a Postgres advisory lock per version (`pinning.PGLocker`, on a dedicated 16-connection pool) and reuses an existing pin whose blob is stored instead of downloading. A pinned version whose blob is gone is downloaded and compared against the pin as before. `TestIntegrationFirstFetchSingleFlightAcrossReplicas`: 2 fetchers, 20 requests, 1 download.

### G-VAL-9 (P2) No hosted/private packages and a single upstream per format
- Evidence:
  - `internal/config/config.go:104` and `internal/formats/npm/client.go:79`: one npm upstream, no auth.
  - `internal/formats/terraform/adapter.go:25-31`: one terraform host.
  - There is no publish or push path.
- Fix (staged):
  1. npm upstream credentials and per-scope upstreams (`@company/*` goes to a private registry).
  2. Multiple terraform registry hosts, including OpenTofu `registry.opentofu.org`.
  3. Decide and document whether hosted publishing is in scope. If not, document the recommended pairing (e.g. GitLab package registry for internal packages) in README.
- Acceptance: a scoped package from an authenticated private fake upstream is approved and served. The README states the hosted-package position.

### G-VAL-10 (P2) Missing client endpoints and integrations
- `npm audit`: no `/-/npm/v1/security/advisories/bulk`. Either proxy it (it leaks package names upstream; make that configurable) or answer from the local vulnerability DB.
- Lockfiles: only `package-lock.json` and `npm-shrinkwrap.json` (`internal/lockfile`). Add `yarn.lock` (v1 and berry) and `pnpm-lock.yaml`.
- Pipeline auth: GitLab CI JWT only (`internal/auth/jwt.go`). Add a GitHub Actions OIDC verifier, with `ref_protected` mapped from `ref` plus branch protection, or via repository/environment claims.
  Done: `internal/auth/github.go` (`YARDLOCK_GITHUB_OIDC_*`, chart `config.githubOidc`) verifies GitHub Actions
  tokens against the issuer's JWKS, allow-lists owners/repositories (optional ID pins) and maps protection from
  configured refs and environments, since GitHub issues no `ref_protected` claim; branch protection itself is not
  read from GitHub. The `actor` is an origin requester, and blocks a reviewer only through the login-to-email map
  (`TestGitHubVerify*`, `TestGitHubProtectedRef`, `TestGitHubActionsOnlyAsks`, `TestDecisionsF05F09F23RealCatalog`).
- Terraform modules (module registry protocol) are not supported.
- Feed mode changes need a restart (`internal/app/serve.go:85-90`); reload them like the feeds file does.
  Done: the mode is stored with the feed (migration 0022), `yardlock feeds apply` sets it and every gateway re-reads
  it every `YARDLOCK_FEED_WATCH_INTERVAL` (`TestFeedModeLive`); the gateway keeps feeds its own file does not list.
- Acceptance: one test per item; `npm audit` against an approved tree exits 0 or reports.

### G-VAL-11 (P2) Blocked-version message often doesn't reach the developer
- Evidence:
  - When some versions are approved, the npm packument is filtered (`internal/formats/npm/adapter.go:136-215`), so `npm install pkg@unapproved` fails with "No matching version" and never sees `X-Yardlock-Request-URL`.
  - `terraform init` never shows the response body (`docs/clients/terraform.md:25`).
- Fix:
  - Add a CLI command `yardlock why <format> <name> <version> [--feed]` that prints status and the request URL, using the preflight `/versions/resolve` endpoint.
  - Mention it in the client docs and in npm's `notice` header where supported.
  - Fix `docs/clients/npm.md` "Blocked install" to describe the "no matching version" case.
- Acceptance: a golden-file test for `yardlock why`; the client docs are updated.
- Done: `yardlock why <format> <name> <version> [--feed F ...]` (default `YARDLOCK_FEED`) reads `/versions/resolve` and prints the version state and, per feed, the state, the open request's outcome and reasons with its link, the revocation reason, or the `yardlock request pkg` command and request form URL. `--json` prints the raw preflight. Golden file `internal/cli/testdata/why.golden.txt`; listed in `yardlock --help`. `docs/clients/npm.md` describes the filtered-packument `ETARGET` case; `docs/clients/terraform.md` points to `yardlock why`. Not done: an `npm-notice` header on filtered packuments.

### G-VAL-12 (P3) Tests against real clients are thin for OCI
- No test runs against a Docker daemon, containerd or BuildKit; there are no large-layer or slow-transfer tests and no yarn/pnpm tests.
- Add a Linux CI e2e job with `docker pull`, `ctr pull` and `docker buildx build` using a `FROM` through Yardlock. Run it after G-VAL-1/2.

---

## C. Readability and usability

### G-UX-1 (P1) Docs contradict the code
- `docs/README.md:10-14` "Implementation status" says `serve` mounts only health/auth and that `migrate`/`worker` don't exist. All are wired (`cmd/yardlock/main.go:45-69`, `internal/app/serve.go:115-145`). Delete the section.
- `README.md:4` advertises Go modules and Helm charts; neither exists (`internal/formats/` has terraform, npm, oci, raw). Use the real list and name Phase 2 explicitly.
- `docs/decisions.md:7` Layout row lists 9 packages and `web/ (later)`. Update it or replace it with a short package map.
- `docs/security/review-2026-12.md` says "Shadow mode: not on main yet"; it is.
- ~~`docs/product.md:27` promises registry-mirrors~~ (fixed: product.md now lists it as planned; see G-VAL-2).
- ~~`README.md:4` format list~~ (fixed in the README rewrite).
- Acceptance: none of the statements above remain; a reviewer can check each claim against the code.

### G-UX-2 (P1) README has no quickstart (largely done 2026-12-12)
- Done: `README.md` rewritten (positioning, how it works, features, formats, local quick start, client snippets,
  policy, adoption, scope, status) and `docs/product.md` rewritten as the product description. Screenshots are in
  `docs/images/`. Remaining: verify the quick start on Docker Desktop and Linux, and keep README claims in step
  with G-VAL-2 (registry-mirrors) and G-SEC-3 (OCI shadow mode), which both are described as "planned" there.
- `README.md` is 8 lines. Add:
  - one paragraph on what it is and what it is not, with an honest scope table (see "Messaging rules" below)
  - prerequisites: Docker or colima, about 6 GB disk for vulnerability databases, make, Go only for building
  - `make local-up && make local-smoke`, the URL, test users and where passwords are
  - links to client setup and deployment
- Flag up front that colima is assumed (`deploy/local/lib.sh:40`). Make Docker Desktop and Linux Docker work, or say they are untested.
- Acceptance: a fresh clone on macOS with Docker Desktop and on Linux reaches a working UI by following only the README.

### G-UX-3 (P1) No configuration reference
- Code reads 78 `YARDLOCK_*` names, 51 in `internal/config`. 14 appear in no doc: `OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`, `OIDC_SCOPES`, `OIDC_DISPLAY_NAME`, `POLICY_FILE`, `S3_ENDPOINT`, `LISTEN_ADDR`, `LOG_LEVEL`, `FORMATS`, `SHUTDOWN_TIMEOUT`, `BLOB_FS_ROOT`, `DATABASE_DSN_FILE`, `DATABASE_ROLE_JOBS`.
- Fix: write `docs/configuration.md` (name, default, required-when, description), generated or test-checked. Add a unit test that fails when a name read in `internal/config` is missing from that doc.
- Acceptance: the test exists and passes.
- Done: `docs/configuration.md` lists every variable (default, required-when, which process reads it), grouped by area, linked from `docs/README.md` and the chart's `values.yaml`. `internal/config/configdoc_test.go` fails when a `YARDLOCK_*` name read in `internal/` or `cmd/` (loader keys plus string literals) is missing from the doc, or when the doc lists a name nothing reads.

### G-UX-4 (P1) Docs written for the agent workflow, not people
- `docs/decisions.md`:
  - Its title says "do not change without a `needs-decision` escalation".
  - Its "Agent rules" section covers branches `t<ID>-<slug>`, "T01 owns contract paths" and `BLOCKED.md`.
  - Cells run to about 1,700 characters (line 41).
- Fix: move agent rules to `CLAUDE.md`/`AGENTS.md`. Turn decisions into short rows that each link to an ADR or doc section.
- Internal ticket IDs (F09, T25b, F11, …) appear about 147 times in docs and about 50 times in Go comments (e.g. `internal/core/approval.go:79,140,143`, `internal/core/types.go:282,300`).
  - In code, replace them with the behaviour they stand for.
  - In docs, keep security IDs only as links into `docs/security/review-2026-12.md`.
- Two ADRs are numbered 0011 (`0011-claude-plugins.md`, `0011-s0-evidence.md`). Make the evidence file an appendix (`0011-claude-plugins-evidence.md`) or move it under `docs/adr/evidence/`.
- Acceptance: `grep -rnE '\b(T[0-9]{2}[a-z]?)\b' internal cmd` returns nothing; decisions.md has no cell over about 400 characters.

### G-UX-5 (P2) CLI top-level help
- `cmd/yardlock/main.go:21-27`: `usage` is one `|`-joined line, which is ambiguous (`worker --role=scan|jobs|audit verify|anchor`), and it exits 2 even for `--help`.
- `Command.Summary` (`internal/cli/cli.go:31`) is never printed. There are two dispatch systems: operator commands in a `main.go` switch and client commands in `cli.Commands()`.
- Fix: one command table with summaries. Group the help into server and client commands, one per line. `yardlock help` and `--help` exit 0.
- Acceptance: golden test of `yardlock --help`.
- Done: `cmd/yardlock/main.go` has one command table (operator commands plus `cli.Commands()`), and help prints each usage with its summary, one per line, grouped into server/operator and client commands. `help`, `--help` and `-h` print to stdout and exit 0; no arguments or an unknown command print help to stderr and exit 2. Golden file `cmd/yardlock/testdata/help.golden`.

### G-UX-6 (P2) Doc comments on the domain layer
- About 52% of exported top-level identifiers lack a doc comment. The worst packages are `internal/auth` (61), `internal/catalog` (54) and `internal/core` (53, e.g. `core/interfaces.go:18-62`).
- No package doc in: audit, blob, blob/fs, blob/s3, queue, scan, scan/vuln.
- Fix: package docs everywhere, and doc comments on every exported identifier in `core`. Enable `revive`'s `exported` rule for `internal/core` in `.golangci.yml`.
- Acceptance: lint passes with the rule enabled for `core`.

### G-UX-7 (P2) Layering: `pipeline` imports the HTTP layer
- `internal/pipeline/pipeline.go:14,41` and `evaluate.go:11,198` import `internal/api` only for `api.DecisionEvent`.
- Fix: move `DecisionEvent` to `internal/core`.
- Acceptance: `go list -deps ./internal/pipeline | grep internal/api` is empty.
- Done: `DecisionEvent` lives in `internal/core` (same fields); `pipeline` no longer imports `api`.

### G-UX-8 (P2) Operator first install is heavy
- `docs/deploy/kubernetes.md` needs about 15 objects (5 DSNs, session key, OCI key, two Ed25519 keys, OIDC, owner role with `CREATEROLE`, Object Lock bucket). Only local has a generator (`cmd/devidp/secrets.go`).
- Fix: `yardlock init-secrets --namespace X` (prints or applies Secrets and generates keys), plus a minimal-values example with one replica, filesystem or MinIO blobs and the test IdP. `values.yaml` image repos say `ghcr.io/example/...` while the docs say `ghcr.io/blackwebwolf/...`; make them consistent.
- Acceptance: the minimal install works on kind with documented commands in under 10 steps.

### G-UX-9 (P3) Long handlers and components
- `internal/api/preflight.go:29` `resolvePackageVersion` (108 lines), `internal/api/requests.go:27` `createRequest` (101), `requests.go:399` `decide` (89).
- `web/src/pages/UsersPage.tsx` (616 lines), `RequestFormPage.tsx` (457).
- `internal/config/config.go` `load()` is 140 lines.
- Error bodies are inconsistent across adapters: terraform uses plain text `http.Error` (`terraform/adapter.go:300`), npm uses JSON.
- Split these when touching them; no dedicated task needed.

---

## D. Open-source readiness

### G-OSS-1 (P1) Missing community files
- Add `SECURITY.md` (private disclosure channel, supported versions, response time), which matters most for a security product.
- Add `CONTRIBUTING.md` (build, test tiers, `make ci-local`, commit style, DCO or CLA decision) and `CODE_OF_CONDUCT.md`.
- Add `.github/ISSUE_TEMPLATE/` (bug, feature), `.github/pull_request_template.md`, `CHANGELOG.md` (start at v0.1.0) and `.github/dependabot.yml` (gomod, npm, github-actions, docker).
- Acceptance: the files exist and GitHub's community profile is complete.
- Done: `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md` (Contributor Covenant 2.1), issue forms + `config.yml`, PR template, `CHANGELOG.md` (0.1.0, 0.1.1, Unreleased) and `dependabot.yml` (weekly, minor/patch grouped). Contributor terms: no CLA, no DCO sign-off (one line in `CONTRIBUTING.md`, owner can change it). Owner still has to turn on private vulnerability reporting (Settings → Code security), which `SECURITY.md` and the code-of-conduct contact rely on.

### G-OSS-2 (P1) Commit identity: decided 2026-12-12
- Decision (owner): every commit is authored and committed as `michal.kajszczak <michal.kajszczak@gmail.com>`.
- Done: the repo-local `user.email` is set to that address.
- Done: all history (every branch and the `v0.1.0` tag) was rewritten to that address and force-pushed (`main` is now `e25456d`).
- **Agents: commit with the address above; do not rewrite history or force-push unless the owner asks for it in that session.**

### G-OSS-3 (P2) Internal process exposed
- Covered by G-UX-4: agent rules, ticket IDs, `needs-decision` escalation language.
- `docs/adr/0011-*` (locking down Claude Code plugins) is niche. Keep it, but frame it in README/docs as an optional use case.

### G-OSS-4 (P1) Published security review has open findings
- `docs/security/review-2026-12.md` publicly lists open issues:
  - F16: scanner subprocesses can read the scan signing key.
  - F18: revoked OCI child manifests are still served via an index.
  - F21: API tokens have no expiry or scope.
  - F17: egress is all-or-nothing.
  - F19: signing-key acceptance has no authority check.
- Before going public, fix at least F16 and F18, or move the open items to private tracking (e.g. GitHub security advisories) and keep only fixed items in the public doc.
- Acceptance: no open finding of medium or higher in public docs without a linked fix or an accepted-risk rationale.
- Done: no finding in `docs/security/review-2026-12.md` is open. F16 fixed: the scan key reaches the worker as `YARDLOCK_SCAN_KEY` (env, no file in the chart or the local stack), every `yardlock` process is non-dumpable (`internal/procguard`), and checks never inherit the environment; residual risk documented. F18 fixed: revoked/rejected index children and their exclusive blobs are refused, the index stays served unchanged (`TestOCIRead/revoked_child_is_not_served_through_its_index`). F17 fixed: `networkPolicy.upstreamRegistryExcept` on `0.0.0.0/0`; stale `deploy/scan-worker/pod.yaml` deleted. F21: optional token `expires_at`; scopes accepted. F25: load-time warning for checksum-only raw artifacts. F08, F19, F22, F27 and the token-read part of F14 accepted, each with its rationale and plan.

### G-OSS-5 (P3) Hygiene
- `go test ./...` walks into `web/node_modules` (it picked up `web/node_modules/flatted/golang/pkg/flatted`). Harmless, but exclude it or document it.
- `web/screenshots/` holds 7.4 MB of PNGs in Git. Keep only what the README uses, or move them to Git LFS or releases.
- Secrets: `gitleaks git` over the full history is clean. Its 2 hits are public npm signing keys in `deploy/local/npm-keys.json`; add them to `.gitleaksignore`. Add a gitleaks step to CI.
- Done: `go.mod` has `ignore ./web/node_modules` (Go 1.25+ directive), so `./...` no longer lists npm-shipped Go packages; `web/` stays outside any Go module build.
- Done: `.gitleaksignore` holds the npm key fingerprints (both history commits plus the `gitleaks dir` form); the `ci` workflow has a `secrets` job running gitleaks over the full history (version and sha256 pinned in `hack/tools.env`). Because `ci.yml` skips docs-only pushes, docs-only commits are scanned on the next code change.
- Screenshots (not changed): no file in `web/screenshots/after/` is referenced by README. README uses `docs/images/approvals-{light,dark}.png`; `docs/images/` also holds identical copies of `package-detail-oci-*` and `request-new-from-client-link-*`. The 64 PNGs (7.4 MB) are referenced only by `web/screenshots/after/README.md` (index) and, as a directory, by `docs/ui-design.md`.

---

## E. Personas (added 2026-12-12)

README and `docs/product.md` now address three personas: developers ("I need a package"), security ("I need to
know what comes in, and have it reviewed") and compliance ("I need evidence, an inventory, and to know where a
package is used"). The developer and security needs are covered. The compliance items below are done
(2026-12-12); see `docs/compliance.md`.

### G-PER-1 (P1) No SBOM export of a feed
- Evidence: release images carry an SBOM, but nothing exports what a feed allows. Each feed is an inventory
  (approved versions with digests), and it is only visible page by page in the UI and `/packages`.
- Fix: `GET /feeds/{feed}/sbom` returns CycloneDX 1.6 JSON. There is one component per version approved in the
  feed. Each component has a `purl` (`pkg:npm/...`, `pkg:oci/...@sha256:...`, `pkg:terraform/...`,
  `pkg:generic/...`) and `hashes` (the pinned digest). Its `properties` hold `yardlock:approved_at`,
  `yardlock:approved_by` (policy rule or person), `yardlock:request` (URL), `yardlock:expires_at` and
  `yardlock:last_pulled`. Add the CLI command `yardlock sbom --feed prod [--format cyclonedx]` and a download
  button on the feed page. Auditor role or above.
- Acceptance: a golden-file test of the document for a feed with npm, OCI, Terraform and raw versions; the output
  validates against the CycloneDX 1.6 schema; revoked and expired versions are absent.
- Done: `GET /feeds/{feed}/sbom` (`internal/sbom`, golden file `internal/sbom/testdata/prod.cdx.golden.json`), `yardlock sbom`, and a download on the new Reports page. Terraform, Helm and raw use `pkg:generic/...?type=<format>`. Readable by any signed-in user, not only auditors: it shows what the package pages already show. Not done: validation against the official CycloneDX JSON schema in CI.

### G-PER-2 (P1) No "where is this version used" query
- Evidence: `pull_log` (`migrations/0001_init.sql`) records feed, version, digest, client and time for every pull,
  but only `LastPulled` (`internal/catalog/stats.go`) reads it, for the `last_pulled` field.
- Fix: `GET /versions/{id}/pulls?since=` returns one row per client and feed with first pull, last pull and
  count. `GET /packages/{format}/{name}/usage` does the same across all versions of a package, for incident
  questions such as "which projects pulled any lodash below 4.17.21 in the last 90 days". Add the CLI command
  `yardlock where-used <format> <name> [<version>|--range <semver>] [--since 90d] [--json]`, a "Used by" panel
  on the package page, and an MCP tool `where_used` (read-only).
- Acceptance: integration test with pulls from two CI projects and one API token across two feeds; the
  aggregation is correct and anonymous pulls are counted but not named.
- Done: `GET /packages/{format}/{name}/usage` (exact `version`, semver `range`, `feed`, `since`), `yardlock where-used`, the "Used by" card on the package page and the MCP tool `where_used`. One package-level endpoint instead of a separate `/versions/{id}/pulls`.

### G-PER-3 (P2) Pull log stores only the subject, not a readable name
- Evidence: CI job tokens produce `Subject: "gitlab:project/<id>"` with `Display` set to the project path
  (`internal/auth/jwt.go`), but `pull_log.client` keeps only the subject, so usage reports show numeric IDs.
- Fix: add `client_display` to `pull_log` and fill it from `Principal.Display`. Reports show the display name
  and keep the subject for joins. Needed by G-PER-2.
- Acceptance: a pull with a CI job token is reported with the project path.
- Done: migration 0020 adds `pull_log.client_display`, filled by every format adapter; OCI pulls now record the client as well.

### G-PER-4 (P2) No "what changed" report for a period
- Evidence: security and compliance reviews ask "what was added, promoted, revoked or expired in `prod` since
  the last review". Today that means filtering audit events by hand.
- Fix: `yardlock changes --feed prod --since 30d [--json|--csv]` and a matching API endpoint. It lists versions
  approved (with the deciding rule or person), promoted, revoked and expired in the period, plus requests
  rejected. CSV is for spreadsheets that auditors use.
- Acceptance: golden-file test for the text and CSV output.
- Done: `GET /feeds/{feed}/changes` (JSON, or CSV with formula-looking cells prefixed by `'`), `yardlock changes`, and the Reports page with a CSV download.

---

## Suggested order
1. G-SEC-1, G-VAL-1 (P0)
2. G-UX-1, G-UX-2, G-OSS-1, G-OSS-4, G-SEC-2 (cheap, unblock a public release)
3. G-VAL-2, G-VAL-3, G-VAL-4, G-VAL-5, G-UX-3, G-UX-4
4. Everything else
