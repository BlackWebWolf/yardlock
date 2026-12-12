<h1 align="center">Yardlock</h1>

<p align="center">
  <strong>Your builds install only the dependency versions someone approved.</strong><br>
  An open-source, self-hosted approval gate for npm, Terraform providers, container images and raw binaries.
</p>

<p align="center">
  <a href="https://github.com/BlackWebWolf/yardlock/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/BlackWebWolf/yardlock/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/BlackWebWolf/yardlock/tags"><img alt="Version" src="https://img.shields.io/github/v/tag/BlackWebWolf/yardlock?label=version"></a>
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-blue"></a>
</p>

<p align="center">
  <img alt="Demo: npm install of an unapproved version is refused with a request link; alice requests it from the CLI; carol approves it in the web UI; the install then succeeds; a coding agent checks a dependency through the Yardlock MCP server and files a request instead of working around the block" src="docs/images/demo.gif" width="860">
</p>

---

Builds pull dependencies straight from public registries. When an upstream release is compromised (a hijacked
maintainer account, a leaked signing key, a poisoned CI pipeline), the bad version reaches every build that asks
for it, often within hours.

Yardlock sits between your builds and those registries. npm, Terraform, Docker and `curl` talk to it as if it were
the registry, but it serves **only versions that were approved for that environment**, pinned by content digest
the first time they were fetched. Anything else gets the client's normal "not found" plus a link to request it.
Requests are scanned and checked against your policy. Then they are auto-approved, held until they are old enough,
or sent to a human, with every decision recorded in a tamper-evident audit log.

If you are looking for an open-source alternative to Artifactory or Nexus for **gating what comes in from public
registries**, this is what Yardlock does.

## Who it is for

**Developers: "I need a package."**
- The install fails with the client's normal error plus a link to request the version. `yardlock why` says what
  is missing and what to do next.
- Request one version, or a whole `package-lock.json`, Dockerfile or Kubernetes manifest, from the CLI, the web UI
  or CI. Routine updates with a clean scan are approved by policy within minutes, so only the rest waits for a
  person.
- Coding agents can check versions and file requests through the MCP server.

**Security: "I need to know what comes in, and have it reviewed."**
- Every new version enters through a request. It is pinned by digest and scanned in an isolated worker, and the
  policy you write decides what is auto-approved, held or sent to review. The requester never approves their
  own request.
- Slack or signed webhooks: approvers get "review needed", the team gets one summary per request with who
  decided and why, and security gets the critical alerts (upstream content changed, signing key changed).
- Revoke a version and it leaves every feed at once. A dashboard shows what builds tried to pull and were refused.

**Compliance: "I need evidence, an inventory, and to know where a package is used."**
- Every approved version carries its evidence: digest, requester and reason, scan verdicts, and the policy rule or
  person that approved it, with dates. Approvals expire, so reviews repeat on a schedule you set.
- Everything is written to a hash-chained audit log anchored to S3 Object Lock. `yardlock audit verify` checks it,
  and the export is plain JSON lines.
- `yardlock sbom --feed prod` exports what a feed allows as a CycloneDX SBOM, with digests and approval
  evidence for each component.
- `yardlock where-used npm lodash --range '<4.17.21'` lists the CI projects and tokens that pulled affected
  versions, from which feed and when. `yardlock changes --feed prod --since 90d` lists what was approved,
  promoted, rejected, revoked or expired, also as CSV. See [docs/compliance.md](docs/compliance.md).

## How it works

```mermaid
flowchart LR
    C["npm / terraform / docker / curl"] -->|"GET from feed 'prod'"| G{"Yardlock gateway"}
    G -->|"approved in prod"| S[("pinned blob<br/>S3")]
    G -->|"not approved"| N["native 404<br/>+ request link"]
    N --> R["Request<br/>(UI, CLI, or CI)"]
    R --> F["fetch once<br/>pin sha256"]
    F --> K["scan in isolated worker<br/>signed verdicts"]
    K --> P{"policy"}
    P -->|auto-approve| A["approved"]
    P -->|hold| H["wait for release age"] --> P
    P -->|review| U["human approver<br/>(never the requester)"] --> A
    P -->|reject| X["rejected"]
    A -.->|"promote"| G
```

- **Feeds** are environments such as `sandbox`, `staging` and `prod`. Each has its own approvers, release-age gate
  and expiry. Clients point at a feed. A version approved in `staging` can be **promoted** to `prod` without
  re-fetching, and the target feed's policy is checked again.
- **Metadata is rewritten per feed.** npm packuments, Terraform's version list and OCI tag lists show only
  approved versions, so a semver range can never resolve to something unapproved.
- **Pinned on first fetch.** The digest is recorded when a version is first downloaded. If upstream later serves
  different bytes for the same version, they are refused and an alert is raised.

## Features

**Approval workflow**
- Request one version, or a whole `package-lock.json`, Dockerfile or Kubernetes manifest in one batch, from the
  UI, the `yardlock` CLI or a CI job.
- Policy as YAML: auto-approve patch and minor bumps with a clean scan, hold releases younger than N days, send
  majors to review, reject on failed scans.
- Four-eyes approval: the requester can never approve their own request.
- **Coding agents ask too:** `yardlock mcp` is an MCP server that lets Claude Code and other agents check a
  version before installing it, pick an approved one, or file a request with a reason. Agents can request,
  never approve. See [docs/clients/ai-agents.md](docs/clients/ai-agents.md).
- Approvals expire. Versions can be revoked, and a revoked version leaves every feed at once.
- Break-glass requests for incidents: fast, but still audited, flagged and approved by someone else.
- **Shadow mode:** put a feed in front of real builds, serve everything, and get a report of what *would* have
  been blocked before you enforce (npm, Terraform, raw and images).

**Supply-chain integrity**
- Content-addressed blob storage with digest pinning, plus upstream signature verification: npm registry
  signatures and Terraform provider GPG signatures.
- Scans run in isolated workers with a restricted database role. Their verdicts are Ed25519-signed and bound to the
  exact digest, and unsigned or mismatched verdicts never auto-approve.
- Built-in checks: integrity, vulnerabilities (Trivy, Grype, OSV-Scanner; all offline databases), npm malware
  heuristics, end-of-life OS and runtimes. You can add your own command-line checks that emit SARIF, CycloneDX VEX
  or OSV.
- Hash-chained audit log (RFC 8785 canonical JSON), anchored to S3 Object Lock. `yardlock audit verify` proves
  nothing was rewritten.

**Operations**
- One Go binary: a stateless gateway plus job and scan workers. PostgreSQL (catalog, queue, audit) and any
  S3-compatible store.
- Sign-in with any OIDC provider or Google Workspace. GitLab CI job tokens work for pipelines, with optional
  protected-ref enforcement for `prod`. API tokens work for the CLI.
- Helm chart with NetworkPolicies, a separate scanner image and in-cluster vulnerability-database refresh.
  Release images are signed with cosign and carry an SBOM.
- Web UI with an approval queue, package pages, dashboards of blocked pulls, audit search and keyboard
  shortcuts.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/approvals-dark.png">
    <img alt="Approvals queue: each pending version with its policy outcome, scan result and requester" src="docs/images/approvals-light.png" width="860">
  </picture>
</p>

## Supported formats

| Format | Client setup | Status |
|---|---|---|
| npm | `registry=` in `.npmrc` (or per scope) | ✅ [docs/clients/npm.md](docs/clients/npm.md) |
| Terraform / OpenTofu providers | `provider_installation { network_mirror }` | ✅ [docs/clients/terraform.md](docs/clients/terraform.md) |
| Docker / OCI images | `docker pull <host>/<feed>/<image>` | ✅ [docs/clients/docker.md](docs/clients/docker.md) |
| Raw binaries (kubectl, helm, …) | `curl` with a pinned checksum | ✅ [docs/clients/raw.md](docs/clients/raw.md) |
| Go modules, Helm charts, Terraform modules | | planned |
| PyPI, Maven, Composer | | later |

## Try it in five minutes

You need Docker with Compose v2 (colima, Docker Desktop or Linux Docker), `make` and about 3 GB of free disk.
Nothing is built: `make try` pulls the released images.

```sh
git clone https://github.com/BlackWebWolf/yardlock.git && cd yardlock
make try          # pull images, generate secrets, start everything, wait until ready
make try-shell    # a shell with npm, terraform, crane and the yardlock CLI, set up as alice
```

The shell can reach the internet only through Yardlock, and prints this walkthrough:

```sh
npm install is-number@7.0.0      # refused: nothing is approved yet; the error links to a request form
yardlock request pkg npm is-number 7.0.0 --feed sandbox --reason "trying Yardlock"
yardlock status 1                # fetched, pinned by digest, checked, auto-approved by the sandbox policy
npm install is-number@7.0.0      # installs
```

The same works for `terraform init` and `crane`. For the human side, open **https://yardlock.localhost:8443**
(local CA: accept the browser warning) and sign in with a test user. Passwords are in `deploy/local/.state/passwords`.

| User | Role |
|---|---|
| `alice` | developer: can request |
| `bob` | approves `sandbox` and `staging` |
| `carol` | approves `prod` |
| `eve` | admin and auditor |

Request something for `prod` as alice (from the shell with `--feed prod`, or in the UI under *Requests → New*), then
approve it as carol under *Approvals*. A requester can never approve their own request.

`make try` runs the lite check set (integrity, npm malware heuristics, end of life) with
[`examples/policy/try.yaml`](examples/policy/try.yaml), so it downloads no vulnerability databases. For every
check, including Trivy and OSV-Scanner (about 2.2 GB of databases), build from source with `make local-up`.
`make local-smoke` runs the whole request → check → approve → install round trip automatically. Stop with
`make local-down`; `make local-reset` wipes everything. Details: [docs/runbooks/local.md](docs/runbooks/local.md).

## Point your clients at a feed

<details open>
<summary><b>npm</b></summary>

```ini
# .npmrc
registry=https://yardlock.example.com/prod/npm/
//yardlock.example.com/prod/npm/:_authToken=${YARDLOCK_TOKEN}
```
</details>

<details>
<summary><b>Terraform / OpenTofu</b></summary>

```hcl
# ~/.terraformrc
provider_installation {
  network_mirror { url = "https://yardlock.example.com/prod/terraform/providers/" }
  direct         { exclude = ["*/*"] }  # never fall back to the public registry
}
credentials "yardlock.example.com" { token = "ylk_..." }
```
</details>

<details>
<summary><b>Docker / OCI</b></summary>

```sh
docker login yardlock.example.com     # password: API token or CI job token
docker pull yardlock.example.com/prod/library/alpine:3.20
docker pull yardlock.example.com/prod/ghcr.io/org/app@sha256:...
```

The feed is the first part of the image name. Approval is per digest; tags are aliases.
</details>

<details>
<summary><b>Raw binaries</b></summary>

```sh
curl -fsSLO -H "Authorization: Bearer $YARDLOCK_TOKEN" \
  "https://yardlock.example.com/prod/raw/kubernetes/kubectl/v1.33.0/kubectl?sha256=<64-hex>"
```
</details>

## Policy in one screen

```yaml
required_scanners:              # auto-approval needs a passing, signed verdict of each kind
  npm: [integrity, vulnerability, malware]
  oci: [integrity, vulnerability, eol]

rules:
  - id: reject-failed-scan
    when: {scan: {status: [fail]}}
    action: reject

  - id: hold-young-release      # nothing younger than the feed's release-age gate (7 days by default)
    when: {feed: [staging, prod], age: {max: feed}}
    action: hold

  - id: patch-minor-clean
    when:
      feed: [staging, prod]
      bump: [patch, minor]
      age: {min: feed}
      scan: {status: [pass], max_severity: {max: medium}}
    action: auto-approve

default: {action: review}       # everything else goes to a person
```

Full examples are in [`examples/policy/`](examples/policy/); the available checks are described in
[docs/checks.md](docs/checks.md).

## Adopting it without breaking builds

1. **Shadow first.** Run a feed in shadow mode: builds keep working, and `yardlock shadow-report` shows what would
   have been blocked. See [runbook](docs/runbooks/shadow-mode.md).
2. **Seed what you already use.** `yardlock seed --repo ./service-a --repo ./infra` finds lockfiles, Dockerfiles and
   Terraform lock files and files them as requests. `yardlock diff package-lock.json --feed prod` shows what is
   still missing.
3. **Enforce per feed.** Switch `sandbox` first, then `staging`, then `prod`. Promotion moves approved versions
   along the path.

## How to secure your environment

Yardlock only helps if clients cannot go around it: `GOPROXY=...,direct`, Docker's mirror fallback and a one-off
`npm config set registry` all skip it. Enforce it in layers:

1. **Network egress:** block the public registries (npm, Go proxy and checksum database, Docker Hub, GHCR, the
   Terraform registry, Helm repositories, GitHub codeload) for laptops (secure web gateway enforced by MDM), clusters
   (private subnets, egress allowlist, NetworkPolicies) and CI. Only Yardlock reaches upstream.
2. **Client configuration:** ship the npmrc, `GOPROXY`, `.terraformrc`, Helm repositories and image names through MDM,
   golden images and CI base images, so the gateway is the default.
3. **Kubernetes:** containerd on every node resolves Docker Hub through Yardlock with no fallback, and an admission
   policy (Kyverno or Gatekeeper) only admits digest-pinned images from the feed that matches the namespace.
4. **CI:** runners whose only route out is Yardlock, and a lockfile check that fails builds resolving elsewhere.

Roll it out as shadow mode, seed, enforce per feed, then close the network. Full guide with configuration snippets and
a Kyverno policy: [docs/securing-your-environment.md](docs/securing-your-environment.md).

## Deploy

- **Kubernetes (any cluster):** Helm chart in [`deploy/helm/yardlock`](deploy/helm/yardlock) →
  [docs/deploy/kubernetes.md](docs/deploy/kubernetes.md)
- **AWS EKS:** RDS, S3 with Object Lock, IRSA → [docs/deploy/eks.md](docs/deploy/eks.md)
- Images are published at `ghcr.io/blackwebwolf/yardlock`, `-scanner` and `-vuln-db`. Deploy them by digest.

## What Yardlock is not

- **Not a private package host.** It proxies and gates upstream registries (public ones, plus private container
  registries you allow-list); it does not accept `npm publish` or `docker push`. Keep your existing registry for internal packages and route only public
  scopes through Yardlock.
- **Not a build cache for speed.** Caching is a side effect; the point is control.
- **Not a vulnerability database.** It runs established open-source scanners and makes their verdicts part of
  an auditable decision.

## Project status

Yardlock is **early (v0.1)**. The core flows above are implemented and covered by unit, integration and real-client
end-to-end tests (`npm ci`, `terraform init`, `crane`). Expect rough edges and breaking changes before 1.0. Design
decisions are recorded as ADRs in [docs/adr/](docs/adr/), and the threat model and internal security review are in
[docs/security/](docs/security/).

## Documentation

| | |
|---|---|
| Product overview | [docs/product.md](docs/product.md) |
| Securing your environment | [docs/securing-your-environment.md](docs/securing-your-environment.md) |
| Client setup | [npm](docs/clients/npm.md) · [Go](docs/clients/go.md) · [Helm](docs/clients/helm.md) · [Terraform](docs/clients/terraform.md) · [Docker/OCI](docs/clients/docker.md) · [raw](docs/clients/raw.md) · [AI coding agents (MCP)](docs/clients/ai-agents.md) |
| Deployment | [Kubernetes](docs/deploy/kubernetes.md) · [EKS](docs/deploy/eks.md) |
| Checks and policy | [docs/checks.md](docs/checks.md) · [examples/policy](examples/policy/) |
| Operations | [runbooks](docs/runbooks/): break-glass, restore, upgrade, key rotation, digest mismatch, shadow mode |
| Notifications | [Slack and signed webhooks](docs/notifications.md): who gets which event |
| Compliance | [Evidence, SBOM, where-used and changes reports](docs/compliance.md) |
| Architecture | [ADRs](docs/adr/) · [REST API (OpenAPI)](api/openapi.yaml) |

## Contributing

Issues and pull requests are welcome. `make test lint` runs the unit tests and linters; `make ci-local` runs
everything the CI does, including integration tests when Docker is available. Please report security issues
privately through GitHub's **Report a vulnerability** button, not in public issues.

## License

[Apache License 2.0](LICENSE)
