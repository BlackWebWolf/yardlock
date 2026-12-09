# Fixed decisions (do not change without a `needs-decision` escalation)

| Topic | Decision |
|---|---|
| Language | Go (go directive 1.26), single binary `cmd/yardlock` |
| Module path | `github.com/BlackWebWolf/yardlock` |
| Layout | `cmd/yardlock`, `internal/{core,catalog,blob,policy,audit,queue,auth,scan,server}`, `internal/formats/{terraform,npm,oci,raw}`, `internal/testutil`, `web/` (React+TS+Vite, later), `deploy/helm`, `api/openapi.yaml`, `migrations/`, `testdata/` |
| Libraries | chi router, pgx v5 + sqlc, River (Postgres queue), aws-sdk-go-v2, go-containerregistry, ProtonMail/go-crypto, log/slog, OpenTelemetry |
| Dev tools | Pinned as Go tool dependencies (`go get -tool`), invoked via `go tool <name>`; no global installs |
| Tests | `go test ./...`; integration tests use testcontainers-go (Postgres 16, SeaweedFS S3) behind the `integration` build tag |
| Approval state | Database first; Git export later |
| Release-age gate | 7 days default, per-feed configurable |
| Docker | Approve digests; tags are aliases |
| Feeds | `prod`, `staging`, `sandbox` created by migration |
| Auth | OIDC for people, GitLab CI job JWT for pipelines, static API tokens for CLI |
| Licence | Apache-2.0 |
| Comments | Few; one-line "why" only for real traps. Rationale goes in commit/MR text |
| Version expiry | `expired` is a global state: one `versions.expires_at` (explicit, else earliest default TTL of the target feeds); at expiry the version leaves every feed. Feed rows have no own expiry (ADR 0004) |
| Feed promotion | Feeds have optional `promotes_from`; promoting an approved version from the source feed is one action, no re-scan/review, recorded as Decision kind `promotion`; manual or auto (min age, no new findings); direct approval still allowed. Seed: staging <- sandbox, prod <- staging (ADR 0007) |
| Batch requests | Target feeds live on the request and are shared by all items; decisions and item status are per item, so rejecting one item does not block others |
| Audit hash | `hash = SHA-256(prev_hash \|\| JCS(event without hash fields))`, JCS = RFC 8785 (ADR 0005; implemented in T12) |
| Licences | `make licenses` (go-licenses) fails CI on GPL/LGPL/AGPL/SSPL/BUSL/unknown in binary and test deps; MPL-2.0 allowed. Dev tools (golangci-lint is GPL-3.0) are not linked and not checked |
| Default expiry | prod/staging 365 days, sandbox 30 days; sandbox has no release-age gate |
| Expiry on promotion | Promotion sets the global expiry to min(now + target feed default, earliest `expires_at` of the requests that approved the version) (ADR 0007; F09, 2026-12-09) |
| Who may promote | Members of the target feed's approver group (prod needs prod approvers); auto promotion = `system:policy`; pipelines also need a protected ref on `require_protected_ref` feeds (F05) |
| Signed scan verdicts | Ed25519 over RFC 8785 JCS of the verdict bound to version id + digest, times truncated to µs; `key_id` = `ed25519:` + hex(SHA-256(pub)[:8]); unsigned/invalid = `error` (ADR 0006) |
| Verdict -> policy | fail -> reject; warn, error, missing -> needs_review; pass -> eligible (ADR 0006). Enforced as policy invariants over every rule (`invariant:scan-fail` beats review/hold rules; `invariant:scan-warn`, `-error`, `-missing` downgrade auto-approve) and again by the pipeline guard, which auto-approves only all-pass verdicts (F10, 2026-12-09) |
| Approver groups | `feeds.approver_groups`; empty = nobody may approve/promote into the feed (fail closed) |
| Feed configuration (2026-12-09) | `YARDLOCK_FEEDS_FILE` (chart `config.feeds`) declares every feed: `approver_groups`, `default_ttl`, `min_release_age` (required), `promotes_from`, `promotion_mode`, `promotion_min_age`, `mode`, `require_protected_ref`; `reader_groups` is reserved and must be empty (F22). `yardlock serve` applies it at start and `yardlock feeds apply --file` on demand, idempotently, in one transaction with `feed.create`/`feed.update` (before/after)/`feed.delete` audit events. Unknown keys fail; a feed missing from the file is an error unless `feeds apply --prune` (serve never deletes). `mode`/`require_protected_ref` must agree with `YARDLOCK_FEED_MODES`/`YARDLOCK_REQUIRE_PROTECTED_REF_FEEDS` when those are set |
| Request discovery (2026-12-09) | A request may name a Terraform or OCI version the catalog has not seen: the gateway checks it upstream (registry version list; one OCI manifest HEAD, a tag resolves to its digest) and records it as `discovered`; the fetch job downloads and verifies as before. npm versions are discovered by the packument fetch |
| Terraform archive URLs (2026-12-09) | `terraform init` (1.14) sends no credentials when downloading an archive from a network mirror, so `<version>.json` lists presigned blob URLs (5 min) instead of `archives/`; the pull is logged when the URL is handed out, one per listed platform |
| UI session routes | `GET /api/v1/me`, `GET /auth/login?return_to=` (same-origin relative path only), `GET /auth/callback`, `POST /auth/logout` |
| CSRF | SameSite=Lax session cookie + required `X-Yardlock-CSRF` header on cookie-authenticated unsafe methods; bearer requests exempt (ADR 0008) |
| UI sessions | Server-side in Postgres (`sessions`); cookie = opaque 256-bit id, signed with `YARDLOCK_SESSION_KEY` (+ `_PREVIOUS`), stored as SHA-256. Absolute 12 h, idle 1 h, IdP group re-check every 5 min via refresh token (all configurable); IdP refusal ends the session. Self revoke `POST /me/sessions/revoke-all`, admin revoke `POST /admin/sessions/revoke` (`YARDLOCK_ADMIN_GROUPS`); all audited (F20, ADR 0008) |
| Adapter routing | `/{feed}/{format}/...` for terraform, npm, raw; OCI is `/v2/{feed}/{repository...}` with the Docker token handshake at `/v2/token`; `FilterMetadata` gets the feed explicitly after T25b merges (ADR 0009) |
| Policy baseline | Callers put the versions currently approved per feed in `PolicyInput.Approved` (feed name -> versions); bump rules use `Approved[Feed.Name]`, falling back to `policy.Options.Baseline` when the key is absent |
| Blob deletion | `BlobStore.Delete(zone, digest)` is idempotent; pinning deletes a quarantine blob after a failed verify unless `Catalog.DigestReferenced` says another version uses it |
| Alias history | `version_alias_history` keeps every alias -> version mapping with first/last seen; `SetAlias` writes it |
| Request kinds | `normal` \| `seed` \| `break_glass`; request `expires_at` caps the approval expiry (never past the feed default). `break_glass` needs a reason, emits `request.break_glass` audit + notification, and still needs a non-requester approver of every target feed (ADR 0010) |
| Expiry bounds | An approver's explicit `expires_at` may only shorten the expiry: it is clamped (catalog) / rejected (API, 400) when later than the target feeds' earliest default TTL or the request's `expires_at`, in every decide path including versions already approved in another feed. No override permission exists (F28) |
| API errors | Error bodies carry only the sentinel's fixed message, the stable `code` and a `request_id`; the wrapped detail is logged server-side with the same id (F24) |
| Release signing | Tag builds run in a separate job (the only one with `packages`/`id-token`/`attestations: write`), build without cache, and sign by digest with keyless cosign plus an SPDX SBOM attestation; PR jobs are read-only (F26) |
| Blocked fetches | Adapters call `Catalog.LogBlocked` on every "not approved" response; `GET /stats/blocked` aggregates per feed/package/version |
| Audit list | `GET /audit/events` (filters type/actor/version/request/time, newest first, seq cursor) has the same group restriction as `/audit/export` |
| Pipelines and protected refs (F05, 2026-12-09) | Pipelines may promote (or approve) into, or file `seed`/`break_glass` requests for, a feed listed in `YARDLOCK_REQUIRE_PROTECTED_REF_FEEDS` (default `staging,prod`; chart `config.requireProtectedRefFeeds`) only when the job JWT says `ref_protected: "true"`; otherwise 403 `protected_ref_required`. Normal requests from any ref are allowed (they only ask; approval and promotion are gated). Sandbox stays open. GitHub Actions OIDC is not an accepted issuer, so it has no protected-ref equivalent and is denied. People and API tokens are unaffected. Pipelines still cannot decide requests. Promotions by pipelines audit `ci` {project_path, pipeline_id, job_id, ref, ref_type, ref_protected} in `version.promote`. `YARDLOCK_CI_JWT_GROUPS` grants pipelines groups |
| Promotion gate (F09, 2026-12-09) | Manual and auto promotion re-check the target feed: release-age gate (`min_release_age`, unknown publish time fails it) and target-feed policy over verified verdicts only (F01). Only auto-approve promotes. Review, hold or reject turn the promotion into a pending request item in the target feed (requester = promoter, so another approver decides; `needs_review`, outcome rule `promotion.target-policy`); API answers 202 with the request. An open pending item is reused; auto promotion does not re-file one a person rejected. Rejecting such an item leaves the version approved elsewhere |
| Revocation authority (F23, 2026-12-09) | Revoke needs approver rights in every feed the version is active in, or membership of `YARDLOCK_REVOKER_GROUPS` (chart `config.revokerGroups`), which may revoke in any feed. Reason required, audited as a `revoke` decision. Revoker membership grants no approve/promote rights; pipelines never revoke. `/me` reports `revoker` |
| Per-feed read access (F22, 2026-12-09) | Deferred: every authenticated principal reads every feed and request. Revisit with `feeds.reader_groups` when feeds become confidential |
| Periodic jobs | `queue.WithPeriodicJobs` + `queue.Periodic`; `feed_promote` and `advisory_recheck` are ordinary queue kinds registered by `schedule.Scheduler.Register` |
| Plugin approvers (ADR 0011, 2026-12-09) | Claude Code plugins are approved by a dedicated approver group (`ai-tooling` by default), not the package approvers |
| Project skills (ADR 0011, 2026-12-09) | Skills committed in company repos (project `.claude/skills`) stay allowed (code review covers them); user-level and non-Yardlock skill sources are blocked |

## Agent rules
- One task = one branch `t<ID>-<slug>`, commits on that branch only. Never push, never touch `main`.
- Only edit paths your task allows. `internal/core`, `api/`, `migrations/` are contract paths owned by T01.
- Done = `make test` and `make lint` pass (plus any task-specific target).
- Blocked or ambiguous: stop, commit what you have, and write `BLOCKED.md` at repo root explaining what decision is needed.
