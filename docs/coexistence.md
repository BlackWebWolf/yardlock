# Running Yardlock next to your existing registry

Most teams already run a package registry: Artifactory, Nexus, a cloud registry, or the registries built into
GitLab or GitHub. Yardlock does not replace it. Yardlock gates what comes in from **public** registries. It does
not host your own packages (`npm publish` and `docker push` are not accepted), and it covers npm, Go modules,
Terraform/OpenTofu providers and modules, container images, Helm charts and raw downloads, not PyPI, Maven or
NuGet.

So in practice both run side by side. This page shows the two setups that work, what each one gives you, and how
to switch builds over without breaking them.

## Setup A: side by side (recommended)

Clients send **public** dependencies to Yardlock and **internal** packages to your existing registry. Each client
can do this with its own configuration, so neither system needs to know about the other.

```mermaid
flowchart LR
  B["builds and laptops"] -->|"public: npmjs, Docker Hub, registry.terraform.io, ..."| Y["Yardlock feed"]
  B -->|"internal: @yourorg/*, registry.internal/*"| R["existing registry"]
  Y --> U["public registries"]
```

| Client | Public dependencies through Yardlock | Internal packages stay on your registry |
|---|---|---|
| npm | `registry=https://yardlock.example.com/prod/npm/` in `.npmrc` | `@yourorg:registry=https://registry.internal/npm/` (one line per internal scope) |
| Go | `GOPROXY=https://yardlock.example.com/prod/go` | `GOPRIVATE=git.internal/*` (fetched directly, or through your own proxy with `GONOPROXY`) |
| Terraform / OpenTofu | `network_mirror` for public providers, `direct { exclude = ["*/*"] }` | a `direct { include = ["registry.internal/*/*"] }` block for your private registry host |
| Docker / OCI | `yardlock.example.com/prod/library/alpine:3.20` | `registry.internal/team/app:1.4` (unchanged) |
| Helm | `helm repo add bitnami https://yardlock.example.com/prod/helm/bitnami` | your chart repository as before |
| PyPI, Maven, NuGet, ... | not covered by Yardlock | unchanged |

What you get:
- Every public version a build uses has a request, an approval and evidence in Yardlock.
- A blocked install shows the client's normal error with a link to request the version, and `yardlock why` names
  the next step.
- `yardlock where-used` and the pull log name the CI project or token that pulled each version, because builds
  talk to Yardlock directly.
- Nothing changes for internal packages or for the ecosystems Yardlock does not cover.

The client pages have the exact snippets: [npm](clients/npm.md), [Go](clients/go.md),
[Terraform](clients/terraform.md), [Docker/OCI](clients/docker.md), [Helm](clients/helm.md), [raw](clients/raw.md).
`yardlock setup <format> --feed prod` prints the configuration for your server.

## Setup B: your registry as Yardlock's upstream

If builds may only reach the internet through an existing proxy repository, Yardlock can fetch from that proxy
instead of the public registry. Clients still talk to Yardlock as in setup A.

| Format | Setting |
|---|---|
| npm | `YARDLOCK_NPM_UPSTREAM=https://registry.internal/api/npm/npm-remote/` |
| Go | `YARDLOCK_GO_UPSTREAM=https://registry.internal/api/go/go-remote` |
| Terraform | `YARDLOCK_TERRAFORM_UPSTREAM`, `YARDLOCK_TERRAFORM_MODULE_UPSTREAM` |
| Container images | `YARDLOCK_OCI_ENDPOINTS=docker.io=registry.internal`, with credentials in `YARDLOCK_OCI_<HOST>_USERNAME` / `_PASSWORD` |

Upstream fetches refuse private address ranges by default. Allow your proxy with `YARDLOCK_UPSTREAM_ALLOW_CIDRS`
(and `YARDLOCK_UPSTREAM_ALLOW_HTTP_HOSTS` if it is plain HTTP). See [configuration.md](configuration.md).

Things to check:
- **npm signatures.** Yardlock verifies npm registry signatures (`dist.signatures`). The proxy must pass package
  metadata through unchanged, or versions are refused as unsigned. `YARDLOCK_NPM_ALLOW_UNSIGNED=true` accepts
  them; the `integrity` hash is still enforced.
- **Go checksums.** Modules are always checked against the checksum database (`YARDLOCK_GO_SUMDB`), whatever
  proxy they came from.
- **Terraform.** Provider `SHA256SUMS` and their GPG signatures are verified as usual, so the mirror must serve the
  publisher's original files.

## Putting Yardlock behind your registry

You can also configure your existing registry to use Yardlock as its remote, so clients keep their current URLs.
This works for serving approved versions, but Yardlock then sees your registry, not the build, as the client:
- Blocked installs show the registry's error. The request link and the `yardlock why` hint may not reach the
  developer.
- `where-used` and the blocked-pulls dashboard name the registry's credentials instead of the CI project.
- If the registry caches what it fetched, a version revoked in Yardlock can still be served from that cache.

Use setup A or B when you can. If you do use this setup, turn off caching for that remote, or set a short
metadata expiry.

## Switching builds over

1. **Discover in shadow mode.** Put `sandbox` in shadow mode and point a few existing pipelines at it. Builds keep
   working, and `yardlock shadow-report` lists what enforcement would block. `staging` and `prod` do not run in
   shadow, because shadow serves unapproved files. See [the runbook](runbooks/shadow-mode.md).
2. **Seed what you already use.** `yardlock seed --repo ./service-a --repo ./infra` lists the versions in your
   lockfiles, Dockerfiles and Terraform lock files; add `--dry-run=false --reason "..."` to file them as requests. Policy can approve a seed in bulk (see the
   `seed-baseline` rule in `examples/policy/standard.yaml`).
3. **Switch clients per repository.** Change `.npmrc`, `GOPROXY`, `.terraformrc` and image names. `yardlock diff
   package-lock.json --feed prod` shows what is still missing. The [CI page](clients/ci.md) has templates.
4. **Enforce feed by feed.** `sandbox`, then `staging`, then `prod`. Keep the old public route open for a while
   for builds you have not switched yet, then close it at the network level.
5. **Close the bypass.** Once builds use Yardlock, block direct access from CI runners and clusters to the public
   registries, so a misconfigured client fails instead of silently going around the gate.
   [Securing your environment](securing-your-environment.md) lists the hosts.
