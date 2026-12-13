# Deploying on Kubernetes

The Helm chart `deploy/helm/yardlock/` runs Yardlock on any Kubernetes cluster. It creates no
cloud resources and holds no secret values: the database, buckets, keys and DNS come from your own
infrastructure code, and the chart references them by name. EKS specifics: [eks.md](eks.md).

The order: [prerequisites](#prerequisites), [install](#install) (images, Secrets, values, sign-in, `helm install`),
then the [after-install checks](#after-install). Reference sections follow.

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
  access blocked. Any S3-compatible store works (`config.s3.endpoint`, `pathStyle`). By default clients
  download approved files from presigned bucket URLs, so their network must reach the bucket (on AWS, the VPC
  S3 endpoint covers in-cluster clients). `config.blobDownloads: stream` sends every download through the
  gateway instead, so clients reach only Yardlock.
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

### Ingress and TLS

`gateway.ingress` renders one Ingress for `gateway.ingress.hosts`; `config.publicUrl` must be the same
origin. A test install serves its test IdP from the same Ingress, on the first host under
`testIdentityProvider.basePath`. Options:

- an in-cluster controller (ingress-nginx, Traefik) with cert-manager or a pre-created TLS Secret in
  `gateway.ingress.tls`;
- a cloud load balancer that ends TLS (AWS ALB with an ACM certificate, [eks.md](eks.md)); leave `tls: []`;
- a private-only entry: an internal load balancer reached over VPN, the Tailscale Kubernetes operator, or a
  tunnel (Cloudflare Tunnel + Access). With the Tailscale operator set `className: tailscale`,
  `hosts: [{host: "", paths: [/]}]` and `tls: [{hosts: [<machine name>]}]`: it names the device from `tls`, and
  `config.publicUrl` is `https://<machine name>.<tailnet>.ts.net`. Package clients (npm, terraform, docker) cannot pass an interactive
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

The scan worker never reaches the internet. Pick one; the chart refuses to render without a choice:

- `vulnDbUpdate.enabled: true` (simplest): a CronJob (daily) and a post-install seed Job run `yardlock vuln-db update`
  into a PVC (`vulnDbUpdate.persistence.size` 5Gi, `storageClassName` empty = cluster default) that the worker
  mounts read-only. Only these pods may reach the DB hosts (`networkPolicy.vulnDbUpdateCIDRs`). NetworkPolicy
  cannot match host names: `deploy/helm/yardlock/examples/values-vuln-db-egress.yaml` lists Google's API
  ranges (trivy's `mirror.gcr.io`, osv's `storage.googleapis.com`), regenerated by `vuln-db-egress.sh` next to
  it. From those pods any Google-fronted API is reachable; they see only the public DBs (no DSN, no S3, no
  service account token). The PVC is `ReadWriteOnce`, so the worker and the refresh pods share a node, or use
  a `ReadWriteMany` class.
- `worker.vulnDbArtifact.enabled: true`: the worker pulls a signed OCI artifact of the databases, which you build
  and host yourself with the workflow this repository ships ([how](../runbooks/vuln-db-artifact.md)). Yardlock does
  not publish one.
- Your own mirror image in `image.vulnDb`: an init container you build that copies the databases from an internal
  mirror into `--dest` (`worker.vulnDbArgs`), allowed out through `networkPolicy.vulnDbMirrorCIDRs`. No release
  image exists for this.

## Install

### Images

Each release tag `vX.Y.Z` publishes multi-arch (amd64, arm64) images, signed with cosign (keyless, from the
`image` workflow) and with SBOM attestations:

| Image | Values |
|---|---|
| `ghcr.io/blackwebwolf/yardlock` | `image.gateway` (gateway, jobs, migrate, audit anchor) |
| `ghcr.io/blackwebwolf/yardlock-scanner` | `image.scanner` (scan worker, vuln-DB refresh) |
| `ghcr.io/blackwebwolf/yardlock-devidp` | `image.devidp` (test installs only) |

The chart defaults to these repositories with tag `v<appVersion>` of the chart. Install from the matching tag and
pin the images by index digest:

```sh
V=v0.4.0
git clone --branch "$V" https://github.com/BlackWebWolf/yardlock.git && cd yardlock
crane digest "ghcr.io/blackwebwolf/yardlock:$V"            # -> image.gateway.digest
crane digest "ghcr.io/blackwebwolf/yardlock-scanner:$V"    # -> image.scanner.digest
# without crane: docker buildx imagetools inspect "ghcr.io/blackwebwolf/yardlock:$V" (the first Digest line)
```

Verify each digest before you use it (cosign 3.x; the signer is the `image` workflow at that tag):

```sh
cosign verify \
  --certificate-identity "https://github.com/BlackWebWolf/yardlock/.github/workflows/image.yml@refs/tags/$V" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "ghcr.io/blackwebwolf/yardlock@sha256:<digest>"
```

Each image is one `linux/amd64` + `linux/arm64` index; arm64 nodes pull the right platform automatically. The index
digest and each platform manifest are signed, and each platform manifest carries its own SPDX SBOM attestation
(`cosign verify-attestation --type spdxjson` with the same identity flags). Signatures are cosign 3 Sigstore bundles
stored as OCI referrers, which cosign 2.x does not find by default.

### Secrets

`hack/k8s-secrets.sh` creates every Secret below and the policy ConfigMap, with the names the chart expects. It
generates all keys and role passwords, keeps objects that already exist, and prints only the two public keys
for your values file:

```sh
export YARDLOCK_OWNER_DSN='postgres://yardlock_owner:<password>@<db-host>:5432/yardlock?sslmode=require'
export YARDLOCK_OIDC_CLIENT_SECRET='<client secret from your identity provider>'
hack/k8s-secrets.sh --dry-run      # shows the kubectl commands
hack/k8s-secrets.sh                # namespace yardlock, policy examples/policy/standard.yaml
```

The password in the DSN must be URL-encoded (`#`, `/`, `?`, `@` and `%` break the DSN otherwise), with no
trailing newline. For a password in a file: `python3 -c 'import sys, urllib.parse;
print(urllib.parse.quote(open(sys.argv[1]).read().rstrip("\n"), safe=""))' pw.txt`.

`--namespace`, `--policy FILE` and `--role-prefix` (for several installs on one PostgreSQL cluster) change the
defaults; `--help` lists them. Without `YARDLOCK_OIDC_CLIENT_SECRET` it skips `yardlock-oidc` (for Google sign-in
only, see [Sign-in](#sign-in)).

What it creates (default names from `values.yaml`):

| Object | Key | Content |
|---|---|---|
| Secret `yardlock-db-owner` | `dsn` | `postgres://<owner>:<pw>@<host>:5432/<db>?sslmode=require` (migrate only) |
| Secret `yardlock-db` | `dsn` | DSN of `yardlock_gateway` (gateway; the user must equal the role name) |
| Secret `yardlock-jobs-db` | `dsn` | DSN of `yardlock_jobs` |
| Secret `yardlock-scan-db` | `dsn` | DSN of `yardlock_scan` (never the gateway's) |
| Secret `yardlock-audit-db` | `dsn` | DSN of `yardlock_audit` |
| Secret `yardlock-session` | `key` (+ optional `previous`) | base64, at least 32 random bytes |
| Secret `yardlock-oci` | `token-key` | base64, at least 32 random bytes |
| Secret `yardlock-terraform-module` | `url-key` | base64, at least 32 random bytes; read only when `terraform-module` is in `config.formats` (signs module archive URLs; without it each gateway pod uses its own key, so archive downloads fail across replicas) |
| Secret `yardlock-scan-signing-key` | `key` | Ed25519 seed, hex (public key in `config.scan.trustedKeys`) |
| Secret `yardlock-audit-anchor-key` | `key` | Ed25519 seed, hex (public key in `config.auditAnchor.trustedKeys`) |
| Secret `yardlock-oidc` | `client-secret` | OIDC client secret of the default provider |
| ConfigMap `yardlock-policy` | `policy.yaml` | policy rules, e.g. `examples/policy/standard.yaml` |

Optional objects you create yourself when you use them:

| Object | Key | Content |
|---|---|---|
| Secret named in `secrets.authProviders` | any | files under `/var/run/yardlock/auth/` (Google client secret, ...) |
| Secret named in `secrets.apiTokens` | `tokens.json` | hashed static API tokens |
| Secret named in `secrets.notifySinks` | `sinks.json` | Slack/webhook sinks |
| ConfigMap named in `files.npmKeys` | `keys.json` | pinned npm signing keys (`deploy/local/npm-keys.json`) |

Keep every retired public key in `trustedKeys`: anchors and verdicts stay verifiable only while their signer
is trusted (runbooks/key-rotation.md).

### Minimal values

A starting `my-values.yaml` for a team install. Replace every `<placeholder>`; group names are examples.

```yaml
image:
  gateway: {digest: "sha256:<gateway-digest>"}
  scanner: {digest: "sha256:<scanner-digest>"}

config:
  publicUrl: https://yardlock.example.com
  s3:
    bucket: <blobs-bucket>
    region: <region>
  auditAnchor:
    bucket: <anchors-bucket>                         # Object Lock enabled
    trustedKeys: ["<audit-anchor-public-key>"]       # printed by hack/k8s-secrets.sh
  scan:
    trustedKeys: ["<scan-signing-public-key>"]       # printed by hack/k8s-secrets.sh
  trustedProxies: ["<load-balancer-cidr>"]

  # Sign-in (see Sign-in below). The client secret is in the Secret yardlock-oidc.
  oidc:
    issuer: https://login.example.com
    clientId: yardlock
    groupsClaim: groups

  # Group names exactly as your identity provider sends them.
  adminGroups: [yardlock-admins]                     # assign groups to people, end sessions
  memberGroups: [engineering]                        # sign in, read, request
  revokerGroups: [security-oncall]                   # revoke in any feed, never approve

  # Feeds and their approvers. A feed without approver_groups has nobody who can approve in it.
  feeds:
    sandbox: {approver_groups: [platform-team], default_ttl: 30d, min_release_age: "0", mode: enforce, require_protected_ref: false}
    staging: {approver_groups: [platform-team], default_ttl: 365d, min_release_age: 7d, promotes_from: sandbox, mode: enforce, require_protected_ref: true}
    prod: {approver_groups: [prod-approvers], default_ttl: 365d, min_release_age: 7d, promotes_from: staging, mode: enforce, require_protected_ref: true}

gateway:
  ingress:
    enabled: true
    className: nginx
    hosts: [{host: yardlock.example.com, paths: [/]}]
    tls: [{secretName: yardlock-tls, hosts: [yardlock.example.com]}]

vulnDbUpdate:
  enabled: true                                      # daily in-cluster refresh of the vulnerability databases

networkPolicy:
  postgresCIDRs: ["<database-cidr>"]
  s3CIDRs: ["<s3-cidr>"]
  upstreamRegistryCIDRs: [0.0.0.0/0]                 # public registries; private ranges stay excluded
```

The policy comes from the ConfigMap `yardlock-policy` (`policy.configMap`), created above. Its rules name the
feeds `sandbox`, `staging` and `prod`: rename feeds in both places, or nothing matches. The default formats are
`terraform`, `npm`, `oci` and `raw`; to add `go`, `terraform-module` or `helm`, see
[runbooks/upgrade.md](../runbooks/upgrade.md#policy). Every other key is in `deploy/helm/yardlock/values.yaml`,
with the environment variables behind it in [configuration.md](../configuration.md).

**Feeds** (`config.feeds`, the feeds file; example `deploy/local/feeds.yaml`). Keys per feed:

| Key | Required | Meaning |
|---|---|---|
| `approver_groups` | yes | groups whose members approve and reject in this feed |
| `default_ttl` | yes | how long an approval lasts, e.g. `365d`, or `never` |
| `min_release_age` | yes | how old an upstream release must be before the policy may auto-approve it, e.g. `7d`, `"0"` |
| `promotes_from` | | the feed versions are promoted from (`staging` from `sandbox`) |
| `promotion_mode` | | `manual` (default) or `auto` (needs `promotes_from`); `promotion_min_age` with `auto` |
| `mode` | | `enforce` or `shadow` ([runbooks/shadow-mode.md](../runbooks/shadow-mode.md)) |
| `require_protected_ref` | | pipelines must run on a protected ref to request into this feed; keep in step with `config.requireProtectedRefFeeds` (default `[staging, prod]`) |
| `monitor` | | what a re-scan that finds a new advisory does: `{notify_at: high, revoke_at: none, revoke_after: 0}` |

The gateway applies the file at every start and audits each change. Feeds missing from it are kept.

### Sign-in

The chart's default provider is any OIDC identity provider (`config.oidc`). In your identity provider:

1. Register a web application (confidential client) with the redirect URI `<publicUrl>/auth/callback`, for
   example `https://yardlock.example.com/auth/callback`. Put its client id in `config.oidc.clientId` and its
   secret in the Secret `yardlock-oidc` (key `client-secret`).
2. Make the ID token carry the user's groups in a claim. Yardlock reads the claim named in `config.oidc.groupsClaim`
   (default `groups`). If your provider only adds it for an extra scope, list the scopes in `config.oidc.scopes`
   (default `openid`, `profile`, `email`, `offline_access`).
3. Use the group values exactly as the token carries them in `adminGroups`, `memberGroups`, `revokerGroups` and
   each feed's `approver_groups`. Some providers send group IDs instead of names; then list the IDs.

Access comes only from groups. The first admin is anyone whose token carries a group listed in `adminGroups`. Admins
can then give more groups to people in the UI (*Users & groups*), on top of what the identity provider sends.

For **Sign in with Google**, which sends no groups, configure a provider in `config.authProviders` and seed the first
admin by email with `config.staticGroups`, as described in
[runbooks/google-sign-in.md](../runbooks/google-sign-in.md). The variables are listed in
[configuration.md](../configuration.md#authentication-and-sessions). CI pipelines authenticate with their own
tokens ([clients/ci.md](../clients/ci.md)).

### helm install

```sh
kubectl label namespace yardlock pod-security.kubernetes.io/enforce=baseline pod-security.kubernetes.io/warn=restricted
helm install yardlock deploy/helm/yardlock -n yardlock --timeout 15m \
  -f deploy/helm/yardlock/examples/values-vuln-db-egress.yaml -f my-values.yaml
```

The migrate hook Job runs first. With `vulnDbUpdate.enabled`, `helm install` then waits for the seed Job that
downloads the vulnerability databases (5-10 minutes). Upgrades: [runbooks/upgrade.md](../runbooks/upgrade.md).

## After install

1. Every pod is ready and the gateway answers:

   ```sh
   kubectl -n yardlock get pods
   curl -fsS https://yardlock.example.com/readyz
   ```

2. Open `https://yardlock.example.com` and sign in as someone in an `adminGroups` group. *Users & groups* is
   in the menu. If it is not, the *Account* page lists the groups Yardlock received: compare them with your
   values (see [Sign-in](#sign-in)).
3. Open *Requests → New* and request the npm package `is-number` version `7.0.0` for `sandbox`. After the scan
   (usually under a minute) its `sandbox` item is approved by the rule `sandbox-open` of the standard policy.
4. Request something for `prod`, then approve it under *Approvals* as a member of that feed's `approver_groups`.
   A requester can never approve their own request.
5. The audit chain anchors and verifies:

   ```sh
   kubectl -n yardlock create job --from=cronjob/yardlock-audit-anchor anchor-now
   kubectl -n yardlock logs -f job/anchor-now
   ```

Then point clients at a feed: `yardlock setup` prints the settings for npm, Go, Terraform, Helm and Docker
([clients/](../clients/)).

## Reference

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

A small install fits **one 2 vCPU / 8 GiB node** with `worker.replicas: 1`, `config.scan.concurrency: 1`,
gateway HPA and PDBs off, and the requests/limits of `examples/values-eks-example.yaml` (worker
640Mi/1280Mi, jobs 160Mi/512Mi, vuln-DB refresh up to 1536Mi). 4 GiB nodes leave no room for a scan plus a DB
refresh plus page cache. Add ~6 GB of node disk for image layers and scratch on top of the PVC.

### Scan queues

Scans wait in two queues: `scan_large` for versions of at least `config.scan.largeMinSize` (default 64Mi) or of a
format in `config.scan.largeFormats` (default `oci`, `helm`), `scan` for the rest. Each worker runs
`config.scan.largeConcurrency` large scans and `config.scan.concurrency` minus that small ones, so a Terraform provider
or multi-arch image never holds up npm and lockfile scans; with `concurrency: 1` the two queues take turns on one
slot. Memory follows `config.scan.concurrency`, the total. With `worker.keda.enabled`, KEDA scales the workers on
the depth of both queues.

## Testing an install

The end-to-end suite for throwaway test installs is in [testing.md](../testing.md).
