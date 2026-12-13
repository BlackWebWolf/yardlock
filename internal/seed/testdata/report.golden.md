# Yardlock seed plan

Generated 2026-12-08. Proposed expiry 2027-03-08. Nothing is approved by this plan.

Target: the end of each entry's promotion chain (normally prod). Each request is decided feed by feed along the chain, by that feed's seed gate, policy and approvers, up to the target; no manual promote is needed.

Entries: 12

## By format

| Name | Entries |
|---|---|
| npm | 3 |
| oci | 7 |
| raw | 1 |
| terraform | 1 |

## By requested feed

| Name | Entries |
|---|---|
| prod | 4 |
| sandbox | 6 |
| staging | 8 |

## Top sources

| Source | Entries |
|---|---|
| cluster prod/shop/web-1 | 3 |
| repo repo-a/Dockerfile | 2 |
| repo repo-a/package-lock.json | 2 |
| repo repo-b/deploy/app.yaml | 2 |
| repo repo-b/package-lock.json | 2 |
| cluster prod/shop/pin-1 | 1 |
| cluster prod/shop/web-2 | 1 |
| cluster prod/tools/tool-1 | 1 |
| repo repo-a/infra/.terraform.lock.hcl | 1 |
| repo repo-b/yardlock-tools.yaml | 1 |

## Warnings

- npm `next@15.0.0-rc.1`: pre-release version
- oci `docker.io/library/node@22`: tag without digest; the digest must be resolved server-side
- oci `docker.io/library/redis@7`: tag without digest; the digest must be resolved server-side
- oci `ghcr.io/acme/app@v1.2.3`: tag without digest; the digest must be resolved server-side
- repo-a/Dockerfile: ${BASE} image reference uses an unresolvable ARG; skipped
