# Yardlock docs

- [product.md](product.md), [decisions.md](decisions.md), [adr/](adr/): what we build and why.
- [Configuration reference](configuration.md): every environment variable, its default and who reads it.
- Deployment: [Kubernetes](deploy/kubernetes.md), [EKS](deploy/eks.md), [ECS Fargate (planned)](deploy/ecs-fargate.md).
- Client setup: [Terraform](clients/terraform.md), [npm](clients/npm.md), [Docker/OCI](clients/docker.md), [raw downloads](clients/raw.md), [Go modules](clients/go.md), [AI coding agents (MCP)](clients/ai-agents.md).
- [CLI for scripts](cli.md): exit codes, `--wait`, JSON shapes, `yardlock setup`.
- [Notifications](notifications.md): Slack and signed webhooks, which events to route where.
- [Observability](observability.md): OpenTelemetry metrics and traces, Prometheus/Grafana/Datadog setup, alerts and trends.
- [Compliance](compliance.md): approval evidence, SBOM per feed, where a package is used, changes in a period.
- Runbooks: [break-glass](runbooks/break-glass.md), [digest mismatch](runbooks/digest-mismatch.md), [restore](runbooks/restore.md), [upgrade](runbooks/upgrade.md), [key rotation](runbooks/key-rotation.md), [signing key changed](runbooks/signing-key-changed.md), [local stack](runbooks/local.md), [tool provenance](runbooks/tool-provenance.md).

## Implementation status

Docs describe the target behaviour of the code in this repo. Current gaps, marked "planned" where they matter:

- `yardlock serve` currently mounts health, metrics and the auth/session routes only. Wiring the format adapters (`/{feed}/terraform|npm|oci|raw/...`), the REST API from `api/openapi.yaml` and the DB-backed token store into `serve` is planned.
- `yardlock migrate` and `yardlock worker` do not exist yet. Existing commands: `version`, `serve`, `audit verify`.
- Every client-facing error carries the request URL (`X-Yardlock-Request-URL` header and `request_url` in the body where the format has a body).

## CI

- `ci.yml`: lint, licences, unit tests. `ui.yml` / `image.yml`: web and image builds.
- `linux-ci.yml` (ubuntu-24.04, actions pinned by SHA): `integration` (`go test -tags integration -race ./...`, testcontainers via the runner's Docker), `e2e` (`-tags "integration e2e scanners"` with terraform, Node 26, trivy and osv-scanner), `govulncheck`. `e2e` and `govulncheck` also run nightly (03:17 UTC).
- Tool pins live in `hack/tools.env` (versions, sha256, HashiCorp key fingerprint). Downloads go through `hack/fetch-tools.sh` (trivy: cosign bundle; osv-scanner: SLSA provenance) and `hack/fetch-terraform.sh` (GPG-verified SHA256SUMS); all fail closed. `make verify-tools` re-runs them. To bump, change version and checksums together, see [tool provenance](runbooks/tool-provenance.md).
- The terraform `init` e2e test skips on macOS (Go ignores `SSL_CERT_FILE`), so Linux CI is the only place it runs.
- `make ci-local` runs lint, licences, unit tests, integration (if Docker/colima is up), e2e/scanner tests (skipping missing tools) and govulncheck.
