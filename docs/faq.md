# FAQ

## What is Yardlock, in one line?

A self-hosted gateway between your builds and public package registries. It serves only the dependency versions
someone approved for that environment, pinned by content digest, and records every decision in a tamper-evident
audit log.

## Is it a replacement for my package registry?

No, it works next to it. Yardlock gates what comes in from public registries. It does not host your own
packages, and it does not cover every ecosystem. Keep your existing registry for internal packages and for
other ecosystems. [Running Yardlock next to your existing registry](coexistence.md) shows how to split the
traffic. If you are looking for an open-source alternative to Artifactory or Nexus specifically for gating
public dependencies, that is what Yardlock does.

## Which package types does it support?

npm, Go modules, Terraform and OpenTofu providers and modules, Docker/OCI images (from Docker Hub, GHCR and
other registries you allow), Helm charts (classic repositories and OCI), and raw downloads such as `kubectl`
or `helm` binaries with a pinned checksum. PyPI, Maven and Composer are not supported yet.

## Will it slow down my developers?

Only for versions nobody has approved yet. The policy decides what needs a person: a typical setup approves
patch and minor updates with clean scans within minutes, holds very new releases for a few days, and sends
majors and failed checks to review. A `sandbox` feed can approve almost everything for experiments. Once a version
is approved, it is served from Yardlock's own storage. A blocked install shows the client's normal error with a
link to request the version, and `yardlock why` names the next step.

## How is this different from a lockfile?

A lockfile pins what one repository already uses. It says nothing about the next `npm install` or `terraform
init -upgrade`, nothing about what the organisation allows, and nothing about who decided a version was fine.
Yardlock adds that decision, per environment, with evidence. Keep your lockfiles: `yardlock diff` checks a lockfile
against a feed.

## How is it different from dependency scanners and update bots?

They are complementary. Update bots propose new versions, and scanners report known vulnerabilities in what you
already use. Yardlock decides what may enter your builds at all, before a build fetches it. It runs open-source
scanners (Trivy, Grype, OSV-Scanner and others) as part of that decision. A CI job on an update bot's pull request can
run `yardlock diff` and file a request for the new versions.

## What happens when a public registry is down?

Approved versions keep working. Their files are served from Yardlock's own storage. npm metadata falls back to the
last copy Yardlock saw, or to the entries stored when each version was approved. New versions cannot be fetched
until the registry is back.

## Can a coding agent get around it?

Not through Yardlock. `yardlock mcp` lets agents check versions and file requests with a reason, never approve.
Blocking direct access from CI runners and clusters to the public registries closes the network route; see
[Securing your environment](securing-your-environment.md).

## What do I need to run it?

PostgreSQL 16, an S3-compatible store (S3 Object Lock for the audit anchor), and an OIDC provider or Google
Workspace for sign-in. The Helm chart runs on any Kubernetes cluster; a small install fits one 2 vCPU / 8 GiB node.
To try it, `make try` starts everything locally with Docker in about five minutes. See
[Kubernetes](deploy/kubernetes.md) and [EKS](deploy/eks.md).

## Does it work without Kubernetes?

The supported install is the Helm chart. The local Docker Compose stack is for trying it out and for development,
not production.

## Which CI systems does it support?

Any CI can use an API token. GitLab CI job tokens and GitHub Actions OIDC tokens work without stored secrets, and
pulls are recorded with the project or repository that made them. See [CI pipelines](clients/ci.md).

## Is it ready for production?

It is early: version 0.x, so expect breaking changes before 1.0, with upgrade notes in the
[changelog](../CHANGELOG.md). The core flows are covered by unit, integration and real-client end-to-end tests,
and an internal security review was published before the first release:
[security/review-2026-12.md](security/review-2026-12.md). Start with shadow mode on a non-production feed.

## Where do I ask a question?

Open an issue with the **Question** form on GitHub. If an install was blocked, start with
[My install was blocked](blocked.md).

## How do I report a security problem?

Privately, as described in [SECURITY.md](../SECURITY.md). Please do not open a public issue.

## What is the licence?

Apache-2.0. Everything these docs describe is in this repository.
