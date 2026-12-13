# Yardlock seed plan

Generated 2026-12-08. Proposed expiry 2027-03-08. Nothing is approved by this plan.

Target: the end of each entry's promotion chain (normally prod). Each request is decided feed by feed along the chain, by that feed's seed gate, policy and approvers, up to the target; no manual promote is needed.

Entries: 5

## By format

| Name | Entries |
|---|---|
| npm | 2 |
| oci | 2 |
| terraform | 1 |

## By requested feed

| Name | Entries |
|---|---|
| staging | 5 |

## Top sources

| Source | Entries |
|---|---|
| repo repo-a/Dockerfile | 2 |
| repo repo-a/package-lock.json | 2 |
| repo repo-a/infra/.terraform.lock.hcl | 1 |

## Warnings

- npm `next@15.0.0-rc.1`: pre-release version
- oci `docker.io/library/node@22`: tag without digest; the digest must be resolved server-side
- repo-a/Dockerfile: ${BASE} image reference uses an unresolvable ARG; skipped
