# Local stack

A complete Yardlock in Docker on one machine (tested on colima, aarch64): gateway, both workers, Postgres,
SeaweedFS (S3), a dev OIDC provider and Caddy for TLS, plus a `clients` container with terraform, npm and crane.
Upstreams are the real public registries. Everything lives in `deploy/local/`.

## Start and stop

```sh
make local-up      # build native-arch images, generate secrets, start, wait for /readyz
make local-smoke   # end-to-end check, prints a table
make local-logs    # follow all logs
make local-anchor  # sign the audit chain head, then audit verify --anchors
make local-down    # stop; data is kept
make local-reset   # asks, then deletes containers, volumes and deploy/local/.state
```

With colima the scripts pick `~/.colima/default/docker.sock` when `DOCKER_HOST` is unset. `SKIP_BUILD=1 make local-up`
reuses the images already built.

## URLs

| What | URL |
| --- | --- |
| UI and API | https://yardlock.localhost:8443 |
| Dev IdP (login page, discovery) | https://yardlock.localhost:8443/idp/ |
| S3 (presigned downloads only) | https://s3.yardlock.localhost:8443 |

Only `127.0.0.1:8443` is published. Caddy's internal CA signs the certificates; its root is exported to
`deploy/local/.state/ca.crt` and is not installed in any trust store. Use `curl --cacert deploy/local/.state/ca.crt`,
or accept the warning in the browser (browsers resolve `*.localhost` to 127.0.0.1 themselves). To trust it in a
browser profile, import that file there by hand.

## Users

Passwords are random per install, in `deploy/local/.state/passwords`; API tokens (`ylk_...`) for the same users are in
`deploy/local/.state/tokens.env`. Both are 0600 and never printed by the scripts.

| User | Groups | Can |
| --- | --- | --- |
| alice | developers | request |
| bob | developers, sandbox-approvers, staging-approvers | approve sandbox and staging |
| carol | prod-approvers | approve prod |
| dana | ai-tooling, revokers | revoke |
| eve | admins, auditors | admin, audit |

The IdP (`cmd/devidp`, build tag `devidp`) keeps sessions and its signing key in memory: restarting it logs everyone
out of the UI. It is never part of the `yardlock` binary or the release images (`cmd/yardlock` has a test for that).

## Feeds and policy

`deploy/local/feeds.yaml` is the `YARDLOCK_FEEDS_FILE`: `sandbox` (no release-age gate, approved by
sandbox-approvers), `staging` and `prod` (7-day minimum release age, protected refs required). Edit it and restart the
gateway (`docker compose -f deploy/local/compose.yaml restart gateway`) to apply; changes are audited as `feed.update`.
The policy is `examples/policy/standard.yaml`: sandbox versions are auto-approved only when every required scanner
(`required_scanners`: oci needs integrity + trivy, npm integrity + osv + npm-heuristics, terraform and raw integrity)
passed; end-of-life OS or runtime (`eol.*` findings) goes to review, and prod rejects it. Everything else goes to
review. Each item's outcome reasons say what ran, e.g. `checked: integrity=pass; required: integrity, trivy; missing:
trivy; no vulnerability scan`.

Scanners are `integrity,npm-heuristics,trivy,osv` (`YARDLOCK_LOCAL_SCANNERS` overrides; dropping trivy or osv means
oci or npm versions always go to review). trivy and osv scan offline: `make local-up` downloads their databases into
the `scan_tmp` volume (`/tmp/vuln`, about 2.2 GB on disk) with `yardlock vuln-db update`, at most once a day
(`YARDLOCK_VULN_DB_REFRESH=1` forces a refresh).

## Using the clients

```sh
docker compose -f deploy/local/compose.yaml exec clients sh
```

The `clients` container sits on an internal network that reaches only Caddy and trusts only the local CA, so every
fetch goes through Yardlock. Tokens are in `/run/secrets/yardlock/tokens.env`. See `deploy/local/smoke/client.mjs` for
working terraform (`network_mirror` + `credentials`), npm (`.npmrc`) and crane (`auth login`) configurations.

## What the smoke test checks

1. Every user's `/me` groups; the UI login redirects to the dev IdP.
2. Unapproved versions are refused with the request link: terraform `hashicorp/null 3.2.3`, npm `is-number@6.0.0`,
   OCI `library/alpine:3.20`.
3. alice requests `hashicorp/null 3.2.4`, `is-number@7.0.0` and `hello-world:latest` into sandbox; the jobs worker
   fetches and the scan worker scans them; the policy auto-approves what passed every required scanner (bob approves
   anything left in review).
4. `terraform init`, `npm install` and `crane pull` succeed through the sandbox feed.
5. A prod request for `is-number@7.0.0` needs review: alice cannot approve her own request, bob (not a prod approver)
   gets 403, carol approves, and `npm install` from prod then works.
6. `audit anchor` signs the chain head and `audit verify --anchors` passes.

A run makes a handful of requests to registry.terraform.io, registry.npmjs.org and Docker Hub. Carol's prod approval
expires after 5 minutes so that the next run exercises the prod flow again; a rerun within those 5 minutes fails the
prod steps.

## Memory

Measured with `docker stats --no-stream` right after a passing smoke run (2026-12-09, colima aarch64):

| Service | Memory | Limit |
| --- | --- | --- |
| seaweedfs | 197 MiB | 384 MiB |
| postgres | 52 MiB | 320 MiB |
| jobs | 24 MiB | 384 MiB |
| clients | 19 MiB | 768 MiB |
| caddy | 18 MiB | 96 MiB |
| scan | 17 MiB | 1536 MiB |
| gateway | 15 MiB | 384 MiB |
| devidp | 2 MiB | 64 MiB |
| **total** | **~345 MiB** | |

The limits are compose `deploy.resources.limits`; the clients and scan containers peak while terraform, npm or a
scanner runs. The scan worker idles at ~18 MiB; with trivy and osv its cgroup peak over a smoke run plus a
`node:14-alpine` scan was 590 MiB, and `yardlock vuln-db update` peaks near 900 MiB while osv-scanner unpacks the npm
database (2026-12-09), hence 1536 MiB. Scans and databases use the disk-backed `/tmp` volume, not memory.

## Troubleshooting

- `make local-up` stops at "gateway did not become ready": it prints the gateway and migrate logs. The gateway needs
  the IdP discovery document at start, so check `devidp` and `caddy` first.
- Secrets are generated once into `deploy/local/.state/secrets.tar` and copied into the `secrets` volume (colima's
  file sharing cannot give 0600 files to the container users). Delete `.state` only with `make local-reset`.
- npm signature keys are pinned in `deploy/local/npm-keys.json` (a copy of `registry.npmjs.org/-/npm/v1/keys`,
  including the key that expired on 2025-01-29, which still verifies versions published before then).
