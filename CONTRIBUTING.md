# Contributing to Yardlock

Thanks for helping. Bug reports, docs fixes and pull requests are all welcome. For anything larger than a small
fix, please open an issue first so we can agree on the approach before you write the code.

Security problems are the exception: report them privately as described in [SECURITY.md](SECURITY.md), never in
a public issue.

## Contributor terms

**No CLA. DCO sign-off (`git commit -s`) is not required.** By opening a pull request you agree that your
contribution is licensed under the project's [Apache-2.0 licence](LICENSE).

## What you need

- Go (the version in `go.mod`); linters and licence checks run through `go tool`, so nothing else is installed.
- Node 26 or newer and npm for the web UI in `web/`.
- Docker with Compose v2 (colima, Docker Desktop or Linux Docker) for integration tests and the local stack.
- Optional, for the e2e and scanner tests: `terraform`, `trivy` and `osv-scanner` on `PATH`. Tests that need a
  missing tool skip. Pinned versions are in `hack/tools.env`.

## Build

```sh
make build        # bin/yardlock
make ui-build     # web UI: lint, typecheck, build, licence check
make image        # gateway image; make image-scanner for the scanner image
make local-up     # full local stack from this checkout (docs/runbooks/local.md)
```

## Tests

| Tier | Command | Needs |
|---|---|---|
| Unit, lint, licences | `make lint licenses test` | Go only. This is what the `ci` workflow runs. |
| Integration | `make test-integration` (`go test -tags integration ./...`) | Docker. On macOS the colima socket is picked up automatically. |
| E2e and scanners | `go test -tags "integration e2e scanners" ./internal/formats/... ./internal/scan/...` | Docker, plus terraform, trivy and osv-scanner (skipped if missing) |
| Everything above + govulncheck | `make ci-local` | The closest local equivalent of CI |
| Web UI | `make ui-test` (vitest, then Playwright) | Node 26 |
| Full e2e, local | `make e2e-local-up`, `make e2e-local`, `make e2e-local-down` | Docker. It runs a separate stack on port 9443. |
| Full e2e, remote | `make e2e-remote YARDLOCK_E2E_URL=...` | A test install on Kubernetes ([docs/testing.md](docs/testing.md#end-to-end-suite)) |
| Helm chart | `make helm-lint helm-template` | helm |

Please run `make ci-local` before you open a pull request. If you touch `web/`, run `make ui-build ui-test` too.
Add or update tests for behaviour you change. Run `make fmt` to format Go code.

## Pull requests

- Keep each pull request to one change, and explain why in the description, not only what.
- Update the docs (`docs/`, `README.md`) when behaviour, configuration or the chart changes, and add an entry
  under **Unreleased** in [CHANGELOG.md](CHANGELOG.md) for anything a user would notice.
- Design decisions are recorded in `docs/decisions.md` and `docs/adr/`. A change that goes against one should
  say so and update the record.
- New dependencies must pass the licence checks (`make licenses`, and `npm run licenses` in `web/`). Copyleft
  licences are not accepted.

## Writing docs

- Describe the problem in terms of the threat (a compromised upstream release reaching builds) and Yardlock's own
  behaviour.
- Yardlock can be called an open-source alternative to Artifactory, Nexus and similar products. Do not describe
  other products as lacking, limited or worse, and do not add comparison tables or claims about their pricing.
  Scope statements are about Yardlock only ("Yardlock does not host private packages; keep your existing registry
  for those").
- Plain words, short sentences, and examples that run.

## Commit style

- Subject line in the imperative mood, sentence case, no trailing period, about 72 characters at most. An
  optional area prefix is fine: `chart: run the migrate hook under its own ServiceAccount`,
  `npm: keep pinned version metadata immutable after first fetch`.
- In the body, explain why and how the change was verified. A short bullet list works well for multi-part changes.
- One logical change per commit. Fix-up commits are best squashed before review.

## Code of conduct

Everyone taking part is expected to follow the [Code of Conduct](CODE_OF_CONDUCT.md).
