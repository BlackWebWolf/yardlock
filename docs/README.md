# Yardlock docs

- [product.md](product.md): what Yardlock does, for whom, and what it is not. [FAQ](faq.md).
- [My install was blocked](blocked.md): what each client's error means and how to request a version.
- [Running Yardlock next to your existing registry](coexistence.md).
- [decisions.md](decisions.md), [adr/](adr/): design decisions and why.
- [Configuration reference](configuration.md): every environment variable, its default and who reads it.
- [Checks and policy](checks.md): the built-in checks, adding your own, and how policy uses their verdicts; example policies in [examples/policy](../examples/policy/).
- [Securing your environment](securing-your-environment.md): closing the routes around Yardlock (network, client configuration, Kubernetes, CI).
- Deployment: [Kubernetes](deploy/kubernetes.md) (images, Secrets, minimal values, sign-in, after-install checks), [EKS](deploy/eks.md).
- [Testing an install](testing.md): end-to-end suite and chart checks (contributors).
- Client setup: [Helm](clients/helm.md), [Terraform](clients/terraform.md), [npm](clients/npm.md), [Docker/OCI](clients/docker.md), [raw downloads](clients/raw.md), [CI pipelines (GitLab, GitHub Actions)](clients/ci.md), [Go modules](clients/go.md), [AI coding agents (MCP)](clients/ai-agents.md).
- [CLI](cli.md): install, scripting: exit codes, `--wait`, JSON shapes, `yardlock setup`.
- [Notifications](notifications.md): Slack and signed webhooks, which events to route where.
- [Observability](observability.md): OpenTelemetry metrics and traces, Prometheus/Grafana/Datadog setup, alerts and trends.
- [Compliance](compliance.md): approval evidence, SBOM per feed, where a package is used, changes in a period.
- [Security review](security/review-2026-12.md): what an internal review found before the first release and how each finding was handled. How to report is in [SECURITY.md](../SECURITY.md).
- Runbooks: [break-glass](runbooks/break-glass.md), [digest mismatch](runbooks/digest-mismatch.md), [restore](runbooks/restore.md), [upgrade](runbooks/upgrade.md), [key rotation](runbooks/key-rotation.md), [signing key changed](runbooks/signing-key-changed.md), [local stack](runbooks/local.md), [tool provenance](runbooks/tool-provenance.md), [shadow mode](runbooks/shadow-mode.md), [Google sign-in](runbooks/google-sign-in.md), [building your own vulnerability database artifact](runbooks/vuln-db-artifact.md).

## CI (for contributors)

- `ci.yml`: lint, licences, unit tests. `ui.yml` / `image.yml`: web and image builds.
- `linux-ci.yml` (ubuntu-24.04, actions pinned by SHA): `integration` (`go test -tags integration -race ./...`, testcontainers via the runner's Docker), `e2e` (`-tags "integration e2e scanners"` with terraform, Node 26, trivy and osv-scanner), `govulncheck`. `e2e` and `govulncheck` also run nightly (03:17 UTC).
- Tool pins live in `hack/tools.env` (versions, sha256, HashiCorp key fingerprint). Downloads go through `hack/fetch-tools.sh` (trivy: cosign bundle; osv-scanner: SLSA provenance) and `hack/fetch-terraform.sh` (GPG-verified SHA256SUMS); all fail closed. `make verify-tools` re-runs them. To bump, change version and checksums together, see [tool provenance](runbooks/tool-provenance.md).
- The terraform `init` e2e test skips on macOS (Go ignores `SSL_CERT_FILE`), so Linux CI is the only place it runs.
- `make ci-local` runs lint, licences, unit tests, integration (if Docker/colima is up), e2e/scanner tests (skipping missing tools) and govulncheck.
