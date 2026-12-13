# Notes for coding agents

Read [CONTRIBUTING.md](CONTRIBUTING.md) first: build and test commands, docs style and commit style apply to agents
too.

- Done means `make test lint` pass, plus `make test-integration` when you touch `internal/catalog`, `internal/api`,
  `migrations/` or a format adapter, and `npm run typecheck && npx vitest run` in `web/` when you touch the UI or
  `api/openapi.yaml` (regenerate types with `npm run gen:api`).
- `api/openapi.yaml` is the API contract: API tests validate every request and response against it.
- Design decisions are in `docs/decisions.md` and `docs/adr/`. Do not change one silently: say so in the change and
  update the record.
- Keep `docs/decisions.md` to headlines: one short line per decision, in the matching section, saying what was decided
  and not how it is built. No table or column names, migration numbers, environment variables, error codes, dates,
  task IDs or plans. Detail goes in the commit message, the code, the reference docs (`docs/configuration.md`, the
  OpenAPI spec) or an ADR when the reasoning is worth keeping. Record only what is built.
- Never rewrite published history or force-push. Never commit secrets, webhook URLs or tokens.
- If something is blocked or ambiguous, stop and ask rather than guess.
