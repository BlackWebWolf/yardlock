# Deploying on Kubernetes

The Helm chart `deploy/helm/yardlock/` runs Yardlock on any Kubernetes cluster. It creates no
cloud resources and holds no secret values: the database, buckets, keys and DNS come from your own
infrastructure code, and the chart references them by name. EKS specifics: [eks.md](eks.md). ECS Fargate:
[ecs-fargate.md](ecs-fargate.md) (planned).

## What runs

| Component | Kind | Image | Talks to |
|---|---|---|---|
| gateway | Deployment (+HPA, PDB) | `yardlock` | Postgres (gateway role), S3 `quarantine/` + `approved/`, upstream registries |
| jobs | Deployment | `yardlock` | Postgres (jobs role), S3, upstreams, notification sinks |
| worker (scan) | Deployment | `yardlock-scanner` | Postgres (scan role), S3 `quarantine/` read-only; no internet |
| migrate | pre-install/upgrade hook Job | `yardlock` | Postgres (schema owner) |
| audit anchor | CronJob (hourly) | `yardlock` | Postgres (audit role, read-only), S3 `audit-anchors/` |
| vuln-DB refresh | CronJob + post-install seed Job (`vulnDbUpdate.enabled`) | `yardlock-scanner` | trivy/osv DB hosts only, writes a PVC the worker mounts read-only |
| test IdP | Deployment (`testIdentityProvider.enabled`, test installs only) | `yardlock-devidp` | nothing (ingress only) |

Release images are multi-arch (amd64, arm64), signed with cosign and published to
`ghcr.io/blackwebwolf/yardlock{,-scanner,-vuln-db,-devidp}`. Deploy them by index digest (`image.*.digest`).

## Prerequisites

### PostgreSQL 16

One database, one schema owner, and one login role per component (ADR 0005/0006). Create the owner by
hand with `CREATEROLE` (it must not be a superuser); `yardlock migrate` (the hook Job) runs as the owner,
applies the schema, creates `yardlock_{gateway,jobs,scan,audit}` and sets each role's password from its
DSN Secret (`config.database.manageRoles`, `setPasswords`). If a DBA manages roles instead, set
`config.database.manageRoles: false` and run `yardlock migrate --print-roles` as the owner after every
upgrade (runbooks/upgrade.md). Several installs on one cluster need distinct role names
(`config.database.roles.*`). Use TLS (`sslmode=require` at least; `verify-full` needs the CA in the image).

### S3-compatible storage

- **Blobs bucket** (`config.s3.bucket`): prefixes `quarantine/` and `approved/`. Versioning on, public
  access blocked. Any S3-compatible store works (`config.s3.endpoint`, `pathStyle`).
- **Anchors bucket** (`config.auditAnchor.bucket`): prefix `audit-anchors/`, **Object Lock** enabled at
  creation with a default retention (ADR 0005 addendum asks for COMPLIANCE; GOVERNANCE is acceptable for a
  throwaway test install because COMPLIANCE objects cannot be deleted by anyone before they expire). Only
  the audit-anchor identity may write here; nobody may delete or change retention.
- **KMS** (optional): SSE-KMS with a customer key and bucket key. The identities then need `kms:Decrypt`
  and `kms:GenerateDataKey` on that key, ideally only via S3 (`kms:ViaService`).

Access per identity (enforced by the cloud IAM, not the chart): gateway and jobs read/write `quarantine/*`
and `approved/*`; the scan worker reads `quarantine/*` only; the audit anchor reads/writes
`audit-anchors/*` only. Gateway, jobs and audit anchor may `ListBucket` (a missing object is then a 404, not a
403); the scan worker needs only `GetObject` on `quarantine/*`, `ListBucket` is optional.

Blob GC (`config.blobGC.enabled`, off by default) runs in the jobs pod and needs `s3:ListBucket` plus
`s3:DeleteObject` on `quarantine/*` (and `approved/*` with `approvedRetention`). On a versioned bucket a
delete only adds a delete marker: add a lifecycle rule that expires noncurrent versions to reclaim space.

### Secrets and ConfigMaps the chart expects

Create these in the release namespace before `helm install` (names are the defaults in `values.yaml`):

| Object | Key | Content |
|---|---|---|
| Secret `yardlock-db-owner` | `dsn` | `postgres://<owner>:<pw>@<host>:5432/<db>?sslmode=require` (migrate only) |
| Secret `yardlock-db` | `dsn` | DSN of `yardlock_gateway` (gateway; the user must equal the role name) |
| Secret `yardlock-jobs-db` | `dsn` | DSN of `yardlock_jobs` |
| Secret `yardlock-scan-db` | `dsn` | DSN of `yardlock_scan` (never the gateway's) |
| Secret `yardlock-audit-db` | `dsn` | DSN of `yardlock_audit` |
| Secret `yardlock-session` | `key` (+ optional `previous`) | base64, at least 32 random bytes |
| Secret `yardlock-oci` | `token-key` | base64, at least 32 random bytes |
| Secret `yardlock-terraform-module` | `url-key` | optional, read only when `terraform-module` is in `config.formats`: base64, at least 32 random bytes (signs module archive URLs; without it each gateway pod uses its own key, so archive downloads fail across replicas) |
| Secret `yardlock-scan-signing-key` | `key` | Ed25519 seed, hex (public key in `config.scan.trustedKeys`) |
| Secret `yardlock-audit-anchor-key` | `key` | Ed25519 seed, hex (public key in `config.auditAnchor.trustedKeys`) |
| Secret `yardlock-oidc` | `client-secret` | OIDC client secret of the default provider |
| Secret named in `secrets.authProviders` | any | files under `/var/run/yardlock/auth/` (Google client secret, ...) |
| Secret named in `secrets.apiTokens` | `tokens.json` | optional hashed static API tokens |
| Secret named in `secrets.notifySinks` | `sinks.json` | optional Slack/webhook sinks |
| ConfigMap `yardlock-policy` | `policy.yaml` | policy rules, e.g. `examples/policy/standard.yaml` |
| ConfigMap named in `files.npmKeys` | `keys.json` | optional pinned npm signing keys (`deploy/local/npm-keys.json`) |

Ed25519 seed and public key in hex:

```sh
openssl genpkey -algorithm ed25519 -out k.pem
openssl pkey -in k.pem -outform DER | tail -c 32 | od -An -v -tx1 | tr -d ' \n'          # seed -> Secret
openssl pkey -in k.pem -pubout -outform DER | tail -c 32 | od -An -v -tx1 | tr -d ' \n'  # public -> values
```

Keep every retired public key in `trustedKeys`: anchors and verdicts stay verifiable only while their signer
is trusted (runbooks/key-rotation.md).

### Ingress and TLS

`gateway.ingress` renders one Ingress for `gateway.ingress.hosts`; `config.publicUrl` must be the same
origin. Options:

- an in-cluster controller (ingress-nginx, Traefik) with cert-manager or a pre-created TLS Secret in
  `gateway.ingress.tls`;
- a cloud load balancer that ends TLS (AWS ALB with an ACM certificate, [eks.md](eks.md)); leave `tls: []`;
- a private-only entry: an internal load balancer reached over VPN, the Tailscale Kubernetes operator, or a
  tunnel (Cloudflare Tunnel + Access). Package clients (npm, terraform, docker) cannot pass an interactive
  login, so exempt the package paths (`/v2/*`, `/<feed>/npm/*`, `/<feed>/terraform/*`, `/<feed>/terraform-module/*`, `/<feed>/raw/*`) from
  any SSO-in-front layer; they authenticate with Yardlock tokens.

Set `config.trustedProxies` to the addresses of the proxy/load balancer whose `X-Forwarded-For` is trusted.

### NetworkPolicy

On by default (`networkPolicy.enabled`); it needs a CNI that enforces it. Egress is deny-by-default per
component; fill in `postgresCIDRs`, `s3CIDRs`, `upstreamRegistryCIDRs` (gateway/jobs; `0.0.0.0/0` only
knowingly: it then excludes `upstreamRegistryExcept`, by default RFC 1918, CGNAT, link-local and loopback, so an
internal mirror needs its own CIDR listed), `notifyCIDRs`, `vulnDbUpdateCIDRs`. `ingressController.namespaceLabels`/`podLabels` select the
in-cluster controller; `ingressController.cidrs` admits sources outside the cluster (a load balancer in IP
target mode). `extraEgress` adds raw egress rules to gateway, jobs, worker and audit anchor, e.g. the cloud
credential endpoint.

### Vulnerability databases

The scan worker never reaches the internet. Pick one:

- `vulnDbUpdate.enabled: true`: a CronJob (daily) and a post-install seed Job run `yardlock vuln-db update`
  into a PVC (`vulnDbUpdate.persistence.size` 5Gi, `storageClassName` empty = cluster default) that the worker
  mounts read-only. Only these pods may reach the DB hosts (`networkPolicy.vulnDbUpdateCIDRs`). NetworkPolicy
  cannot match host names: `deploy/helm/yardlock/examples/values-vuln-db-egress.yaml` lists Google's API
  ranges (trivy's `mirror.gcr.io`, osv's `storage.googleapis.com`), regenerated by `vuln-db-egress.sh` next to
  it. From those pods any Google-fronted API is reachable; they see only the public DBs (no DSN, no S3, no
  service account token). The PVC is `ReadWriteOnce`, so the worker and the refresh pods share a node, or use
  a `ReadWriteMany` class.
- `worker.vulnDbArtifact.enabled: true`: the worker pulls the daily signed OCI artifact
  (runbooks/vuln-db-artifact.md).

### Checks

`config.scan.scanners` names the checks the scan worker runs (docs/checks.md); the policy's
`required_scanners` must be satisfiable by them. Built-ins: `integrity`, `npm-heuristics`, `eol`, `trivy`, `osv`,
`grype`, `trivy-config`, `helm-images`. Adding `grype` needs ~3.5 GB more on the vuln-DB PVC (`vulnDbUpdate.enabled` only; the signed artifact
carries trivy and osv) and egress from the refresh pods to grype's DB host, which is not in the Google ranges.

External checks go in `config.scan.checks`: a list of checks-file entries (docs/checks.md#external-checks-no-code).
The chart renders them into the ConfigMap `<release>-checks` and mounts that one file as `YARDLOCK_CHECKS_FILE` on
the gateway, jobs and scan workers and the vuln-DB jobs, so the policy validates against the same checks the
worker runs; a change restarts them all (`checksum/checks`). Name an external check in `config.scan.scanners` to
run it; its binary must exist in the scanner image. Example: `deploy/helm/yardlock/ci/checks-values.yaml`. The
values are trusted configuration: they choose commands the scan worker executes.

Check settings (severity thresholds, binaries, database age; docs/configuration.md#scanning) go in
`config.scan.settings`, rendered as `YARDLOCK_<KEY>` on the scan worker only, e.g.
`{TRIVY_CONFIG_FAIL_SEVERITY: high}`. A key no built-in check declares fails the render. `config.extraEnv` reaches the
gateway and jobs, never the scan worker; `worker.extraEnv` is the scan worker's own (for example `HTTPS_PROXY` named in
an external check's `env` allow-list) and refuses `YARDLOCK_*` names, which stay chart-managed.

### Sizing

Measured on the local stack: one scan peaks at ~590 MiB (`node:14-alpine`), `vuln-db update` at ~900 MiB,
the trivy + osv databases take ~2.2 GB on disk (5 Gi PVC leaves room for a refresh). Gateway ~200 MiB, jobs
~160 MiB at rest; jobs and worker stream OCI blobs through `/tmp` (ephemeral storage up to 2-4 GiB).

Scans run in two lanes (River queues): `scan_large` for versions of at least `config.scan.largeMinSize` (default
64Mi) or of a format in `config.scan.largeFormats` (default `oci`, `helm`), `scan` for the rest. Each worker runs
`config.scan.largeConcurrency` large scans and `config.scan.concurrency` minus that small ones, so a Terraform provider
or multi-arch image never queues npm and lockfile scans behind it; with `concurrency: 1` the two lanes take turns on
one slot. Memory follows `config.scan.concurrency`, the total. KEDA scales on the depth of both lanes.

A small install fits **one 2 vCPU / 8 GiB node** with `worker.replicas: 1`, `config.scan.concurrency: 1`,
gateway HPA and PDBs off, and the requests/limits of `examples/values-eks-example.yaml` (worker
640Mi/1280Mi, jobs 160Mi/512Mi, vuln-DB refresh up to 1536Mi). 4 GiB nodes leave no room for a scan plus a DB
refresh plus page cache. Add ~6 GB of node disk for image layers and scratch on top of the PVC.

## Install

```sh
kubectl create namespace yardlock
kubectl label namespace yardlock pod-security.kubernetes.io/enforce=baseline pod-security.kubernetes.io/warn=restricted
# Secrets and ConfigMaps from the table above, then:
kubectl -n yardlock create configmap yardlock-policy --from-file=policy.yaml=examples/policy/standard.yaml
helm install yardlock deploy/helm/yardlock -n yardlock --timeout 15m -f my-values.yaml
```

`helm install` waits for the post-install vuln-DB seed Job (5-10 minutes). Upgrades: runbooks/upgrade.md.

## End-to-end suite

`make e2e-remote` runs the full suite against a **test install** on any cluster: sign-in, users and groups,
request → fetch → scan → approve → promote for npm, Terraform and OCI, rejection, revocation, EOL images,
real `npm`/`terraform`/`crane` clients in a Job, audit anchoring, and the Playwright UI specs. It changes the
install's data (approvals, one permanent revocation per run), so never point it at a real install.

The test install needs `environment: test` and `testIdentityProvider.enabled: true` (the chart refuses the
test IdP otherwise), the test IdP as the default provider (`config.oidc.issuer: <publicUrl>/idp`,
`clientId: yardlock-test`), an `e2e-strict` provider, the feeds `sandbox` → `staging` → `prod`, and
`secrets.apiTokens`/`authProviders` set; `deploy/helm/yardlock/ci/test-install-values.yaml` is a complete
example on top of the EKS example. Generate the test users before `helm install` (the test IdP and the
gateway read the Secrets at start; after a later run, `kubectl -n yardlock rollout restart deploy`):

```sh
kubectl apply -f test/e2e-remote/namespace.yaml                  # namespace yardlock-e2e for the client Job
test/e2e-remote/test-users.sh https://yardlock-test.example.com    # test users + Secrets, see the script header
helm install yardlock deploy/helm/yardlock -n yardlock --timeout 15m -f values-eks.yaml -f values-test.yaml
make e2e-remote YARDLOCK_E2E_URL=https://yardlock-test.example.com KUBECONFIG=$HOME/.kube/yardlock-test
```

| Input | Default | Meaning |
|---|---|---|
| `YARDLOCK_E2E_URL` | (required) | public URL of the test install; also used by the client Job from inside the cluster |
| `KUBECONFIG` | kubectl default | reads the test users Secret, creates the client Job, triggers an audit-anchor run |
| `YARDLOCK_E2E_USERS_SECRET` | `yardlock-test-users` | Secret with keys `passwords` and `tokens.env` (written by `test-users.sh`) |
| `YARDLOCK_E2E_NAMESPACE` / `YARDLOCK_E2E_RELEASE` | `yardlock` / `yardlock` | where the install runs |
| `YARDLOCK_E2E_CLIENTS_NAMESPACE` | `yardlock-e2e` | namespace of the client Job |
| `YARDLOCK_E2E_CA` | none | CA file when the URL's certificate is private; the laptop and the client Job trust it |
| `YARDLOCK_E2E_UI=0` | UI on | skip the Playwright specs |

The kubeconfig needs: `get` on Secrets in the install namespace, `create` Jobs there (from the audit-anchor
CronJob), and create/delete of ConfigMaps, Secrets and Jobs plus `get` of pod logs in the clients namespace.
The client Job (`test/e2e-remote/clients-job.yaml`, images pinned by digest) runs as non-root under the
`restricted` Pod Security level; its NetworkPolicy allows DNS and HTTPS except link-local (no node metadata).
The client pods must resolve and reach `YARDLOCK_E2E_URL`; for an internal load balancer that is usually the
case already.

Results land in `deploy/e2e/results/` (gitignored): `suite.junit.xml`, `ui.junit.xml`, `suite.md`,
`summary.md`, and `state.json` with the versions the suite approved. Re-runs reuse approved versions.
Revocation is permanent (ADR 0004) and there is no delete API, so cleanup is revoke-only:
`make e2e-remote-cleanup YARDLOCK_E2E_URL=...`; the next run moves to the next candidate versions in
`deploy/e2e/suite.mjs`.

Without a cluster, `make e2e-local-up` / `make e2e-local` / `make e2e-local-down` run the same suite against
a second local compose stack (runbooks/local.md).
