# Fixed decisions (do not change without a `needs-decision` escalation)

| Topic | Decision |
|---|---|
| Language | Go (go directive 1.26), single binary `cmd/yardlock` |
| Module path | `github.com/BlackWebWolf/yardlock` |
| Layout | `cmd/yardlock`, `internal/{core,catalog,blob,policy,audit,queue,auth,scan,server}`, `internal/formats/{terraform,npm,oci,raw}`, `internal/testutil`, `web/` (React+TS+Vite, later), `deploy/helm`, `api/openapi.yaml`, `migrations/`, `testdata/` |
| Libraries | chi router, pgx v5 + sqlc, River (Postgres queue), aws-sdk-go-v2, go-containerregistry, ProtonMail/go-crypto, log/slog, OpenTelemetry |
| Dev tools | Pinned as Go tool dependencies (`go get -tool`), invoked via `go tool <name>`; no global installs |
| Tests | `go test ./...`; integration tests use testcontainers-go (Postgres 16, MinIO) behind the `integration` build tag |
| Approval state | Database first; Git export later |
| Release-age gate | 7 days default, per-feed configurable |
| Docker | Approve digests; tags are aliases |
| Feeds | `prod`, `staging`, `sandbox` created by migration |
| Auth | OIDC for people, GitLab CI job JWT for pipelines, static API tokens for CLI |
| Licence | Apache-2.0 |
| Comments | Few; one-line "why" only for real traps. Rationale goes in commit/MR text |

## Agent rules
- One task = one branch `t<ID>-<slug>`, commits on that branch only. Never push, never touch `main`.
- Only edit paths your task allows. `internal/core`, `api/`, `migrations/` are contract paths owned by T01.
- Done = `make test` and `make lint` pass (plus any task-specific target).
- Blocked or ambiguous: stop, commit what you have, and write `BLOCKED.md` at repo root explaining what decision is needed.
