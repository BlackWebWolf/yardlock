# Private test deployment (k3s on EC2, Tailscale, RDS, S3)

One EC2 instance runs k3s and the unmodified Helm chart; RDS PostgreSQL 16 holds the catalog, two S3
buckets hold blobs and audit anchors. Nothing listens on the internet: the instance's security group has
no inbound rules, the app and the k3s API are reachable only over Tailscale, and SSM Session Manager is
the break-glass shell (no SSH key exists). Code: `deploy/terraform/private-test/`.

Target: AWS account behind CLI profile `priv`, `eu-central-1`. The provider refuses any other account
(`allowed_account_ids`) and any profile other than `priv` (variable validation).

The install runs the full scanner set (integrity, npm-heuristics, trivy, osv) with the same feeds, groups and
policy as the local stack, offers Google sign-in plus a test IdP with generated users, and is exercised end
to end by `make e2e-remote` (see [End-to-end suite](#end-to-end-suite)).

## Design

| Piece | Choice |
|---|---|
| Network | New VPC `10.70.0.0/16` (clear of k3s `10.42/16`, `10.43/16`, Tailscale `100.64/10` and the account's existing VPCs). One public subnet (1a) for the instance, two private subnets (1a, 1b) for RDS, S3 gateway endpoint, no NAT, IPv4 only. The default SG is emptied. |
| Why no NAT | The host needs real internet egress anyway (Tailscale, GHCR, npm/Terraform/OCI upstreams, vuln DBs, Ubuntu updates), so "NAT-less with interface endpoints" does not work on its own. A public IPv4 address with zero inbound rules costs ~$3.65/month; a NAT gateway ~$38/month plus $0.052/GB; interface endpoints ~$8.80/month each and still need the NAT. The S3 gateway endpoint is free and keeps blob traffic off the internet path. |
| Host | `t4g.large` (arm64, 2 vCPU, 8 GiB; see [Sizing](#sizing)), Ubuntu 24.04 by dated SSM parameter (`/aws/service/canonical/ubuntu/server/24.04/stable/20261205/<arch>/hvm/ebs-gp3/ami-id`), 40 GB gp3 encrypted with the CMK, IMDSv2 only (hop limit 2), CPU credits `standard`. |
| k3s | `v1.37.3+k3s1`, binary checked against a pinned SHA-256 (no `curl \| sh`), secrets encryption at rest on, bundled Traefik + ServiceLB (ports 80/443 on the host, open to the tailnet only), NetworkPolicy enforced by kube-router, local-path PVCs. CoreDNS resolves the node's `ts.net` name to Traefik inside the cluster, so in-cluster clients (e2e Job) use the real URL and certificate. |
| Tailscale | `1.106.4` from the static tarball, pinned SHA-256. Auth key read at boot from SSM. `--ssh=false`, no routes, no exit node, AWS DNS kept; `tailscale serve reset` and `tailscale funnel reset` run on every boot. |
| TLS | `tailscale cert` for `<hostname>.<tailnet>.ts.net` into Secret `yardlock-tls`, refreshed daily by a systemd timer. Certificate names are public in CT logs (the hostname leaks, not access). |
| RDS | PostgreSQL 16.16, `db.t4g.micro`, 20 GB gp3, CMK-encrypted, private subnets, SG ingress 5432 from the host SG only, `rds.force_ssl=1`, 7-day backups, deletion protection, final snapshot on delete, no auto minor upgrades. Master user `yardlock_owner` = the schema owner migrate runs as. |
| S3 | `yardlock-private-test-blobs-<account>` (`quarantine/`, `approved/`) and `yardlock-private-test-anchors-<account>` (`audit-anchors/`). Both: SSE-KMS with the CMK + bucket key, all public access blocked, BucketOwnerEnforced, versioning, TLS-only policy. Blobs: noncurrent versions expire after 30 days, incomplete uploads after 7. Anchors: Object Lock **GOVERNANCE, 7 days** default retention. |
| KMS | One CMK (`alias/yardlock-private-test`), yearly rotation, 7-day deletion window. Encrypts S3, RDS, EBS and the SSM parameters. |
| Secrets | DB passwords: Terraform `ephemeral "random_password"` written with write-only attributes (`password_wo`, `value_wo`) into RDS and SSM SecureStrings `/yardlock/private-test/db/{owner,gateway,jobs,scan,audit}-password`; in neither the state nor the plan. Session/OCI keys, the scan and anchor Ed25519 seeds, the admin API token, the test IdP users and the OIDC client secrets are generated or fetched on the host by `bootstrap/render-secrets.sh` straight into k8s Secrets (k3s encrypts them at rest). |
| Scanners | `integrity`, `npm-heuristics`, `trivy`, `osv`. The trivy and osv databases are fetched in the cluster by `yardlock vuln-db update` (CronJob `yardlock-vuln-db`, daily 04:41 UTC, plus a post-install seed Job) onto a 5 Gi PVC that the worker mounts read-only. trivy scans with `--cache-backend memory`, so a read-only DB works. |
| Sign-in | Google (`config.authProviders`, `allow_any_account` narrowed by `google_allowed_emails`), and the test IdP (`cmd/devidp`, image `yardlock-devidp`) at `/idp` on the same host, as providers `default` (groups from its token) and `e2e-strict` (group required, for "Waiting for access"). The chart renders the test IdP only with `environment: test`. |

### Deviations from the production design (accepted for a test env)

- **GOVERNANCE instead of COMPLIANCE Object Lock** (ADR 0005 addendum asks for compliance). Compliance
  objects cannot be deleted by anyone, root included, until retention ends, so the test bucket could not be
  torn down. Keep `config.auditAnchor.retention` empty: a per-object retention is written in COMPLIANCE mode.
- **One IAM identity for every pod.** All pods but the vuln-DB refresh and the test IdP get the instance role
  through IMDS. On k3s there is no IRSA, so ADR 0006 (scan worker reads `quarantine/` only) and the ADR 0005
  addendum (only the anchor job may write `audit-anchors/`) are **not enforced at the IAM layer here**: a
  compromised scanner can read and write `approved/` and write anchors. What still holds: DB role separation
  (per-role DSNs and Postgres grants), signed verdicts, NetworkPolicies, and the bucket policy that denies the
  role any delete, retention change or governance bypass on the anchors bucket.
- **Vuln-DB egress is "Google APIs", not two hostnames.** NetworkPolicy cannot match names, so the refresh pod
  may reach Google's own ranges (`goog.json` minus `cloud.json`, 300 IPv4 prefixes, `values-vuln-db-egress.yaml`,
  regenerate with `vuln-db-egress.sh`) on 443. Residual risk: from that pod, any Google-fronted API is
  reachable, including GCS buckets an attacker owns, so a compromised scanner image could exfiltrate what that
  pod sees. The pod sees only the public vuln DBs: no IMDS (host NetworkPolicy), no DB DSN, no S3, no service
  account token. The worker itself has no internet egress. The `ghcr.io` fallback of trivy is not allowed.
- **A test IdP with known users ships in the install.** It is a separate image, reachable only over the
  tailnet, and its users and passwords are generated on the node; `environment: test` gates it in the chart.
  Never set `testIdentityProvider.enabled` elsewhere (ADR in `docs/decisions.md`).
- **Single replicas, no HPA/PDB** (one node).
- **DB TLS is `sslmode=require`, not `verify-full`**: the distroless image does not carry the RDS CA bundle.
  The path is VPC-internal and SG-locked.

### What the instance role may do (exhaustive)

| Statement | Actions | Resources |
|---|---|---|
| Session Manager | `ssm:UpdateInstanceInformation`, `ssmmessages:{Create,Open}{Control,Data}Channel` | `*` (AWS requires it). Deliberately not `AmazonSSMManagedInstanceCore`, which also grants `ssm:GetParameter` on every parameter. |
| Own parameters | `ssm:GetParameter` | `arn:aws:ssm:eu-central-1:<account>:parameter/yardlock/private-test/*` |
| KMS | `kms:Decrypt`, `kms:GenerateDataKey` | the CMK, only via `ssm.eu-central-1.amazonaws.com` or `s3.eu-central-1.amazonaws.com` |
| Blobs list | `s3:ListBucket` | blobs bucket (unconditional, so a missing blob is a 404 and not a 403) |
| Blobs objects | `s3:GetObject`, `PutObject`, `DeleteObject`, `AbortMultipartUpload` | `blobs/quarantine/*`, `blobs/approved/*` |
| Anchors list | `s3:ListBucket` | anchors bucket, `s3:prefix` = `audit-anchors/*` |
| Anchors objects | `s3:GetObject`, `s3:PutObject` | `anchors/audit-anchors/*` |
| Bucket-policy deny | `BypassGovernanceRetention`, `DeleteObject(Version)`, `PutObjectRetention`, `PutObjectLegalHold`, `PutBucketObjectLockConfiguration`, `PutLifecycleConfiguration`, `PutBucketPolicy`, `PutBucketVersioning` | anchors bucket, for this role |

The Tailscale auth key and the Google client secret parameters (encrypted with the AWS-managed `aws/ssm`
key) are readable through the `/yardlock/private-test/*` statement; `aws/ssm` allows decrypt via SSM for
account principals.

### Sizing

Measured on the local stack: the trivy + osv databases take ~2.2 GB on disk, a scan peaks at ~590 MiB, a
`vuln-db update` at ~900 MiB. On a 4 GiB `t4g.medium` the sum (k3s ~700 MiB, OS ~400, worker 590, DB
update ~900, gateway + jobs ~200, e2e client Job ~400) is ~3.2 GiB with no headroom for page cache or a
second scan, so the default is **`t4g.large`** (8 GiB): **+$28.03/month** (730 h × $0.0384 more). Disk goes
30 → **40 GB** (+$0.95/month): the DB PVC (2.2 GB, 5 Gi requested), a second copy during an update, image
layers (~3 GB) and blobs in tmp. Requests/limits in `values-private-test.yaml`: worker 640Mi/1280Mi, gateway
192Mi/512Mi, jobs 160Mi/512Mi (2 Gi ephemeral), vuln-DB refresh up to 1536Mi (3 Gi ephemeral).

## State

Default: local `terraform.tfstate` in the module directory (gitignored). The state holds no passwords
(write-only attributes), but it does hold ARNs, bucket names and the account id: keep it on the encrypted
laptop disk, or move to S3 before anyone else applies:

1. (apply step, by hand) create a bucket, e.g. `yardlock-private-test-tfstate-<account>`, with versioning,
   SSE-KMS, all public access blocked and a TLS-only policy.
2. Add to `versions.tf`:

   ```hcl
   backend "s3" {
     bucket       = "yardlock-private-test-tfstate-<account>"
     key          = "private-test/terraform.tfstate"
     region       = "eu-central-1"
     profile      = "priv"
     encrypt      = true
     use_lockfile = true
   }
   ```

3. `terraform init -migrate-state`.

Providers are pinned exactly (`hashicorp/aws 6.74.0`, `hashicorp/random 3.9.1`) and
`.terraform.lock.hcl` carries hashes for `darwin_arm64`, `linux_amd64` and `linux_arm64`. `aws 6.75.0`
(published 2026-12-03) is deliberately skipped: it landed two days before HCSEC-2026-64 was detected;
re-check the advisory's affected range before bumping. After a bump, regenerate the lock with
`terraform providers lock -platform=darwin_arm64 -platform=linux_amd64 -platform=linux_arm64`.

## First deploy (checklist)

**OWNER** steps change accounts, keys or AWS and are done by hand. **AUTOMATED** steps are scripts that
run on the node or the laptop without new decisions. Commands run from `deploy/terraform/private-test/`
unless stated. Tools: Terraform **1.14.1** exactly, Helm 4.0.x, `kubectl`, `cosign` 2.x, `crane`, AWS CLI
with profile `priv`, Session Manager plugin, Tailscale on the laptop, Node 22 (e2e).

### 1. OWNER: tailnet

Admin console > DNS: MagicDNS **on**, HTTPS certificates **on**. Note the tailnet name (`tailXXXX.ts.net`).
ACLs: a tag `tag:yardlock-test` owned by you; only your devices may reach it on 443 and 6443; no `funnel`
node attribute. Expected: `tailscale status` on the laptop lists your devices; the domain is shown under DNS.

### 2. OWNER: Tailscale auth key → SSM

Create a one-off (reusable=false), pre-approved, tagged (`tag:yardlock-test`) auth key with a short expiry:

```sh
aws ssm put-parameter --profile priv --region eu-central-1 \
  --name /yardlock/private-test/tailscale-auth-key --type SecureString \
  --value "$(pbpaste)"      # from the admin console; keeps it out of shell history
```

Expected: `{"Version": 1, "Tier": "Standard"}`. Delete it after step 8 (node state lives in
`/var/lib/tailscale`); a rebuilt instance needs a new key.

### 3. OWNER: Google OAuth client (optional; the test IdP works without it)

Google Cloud console > APIs & Services > Credentials > Create OAuth client ID, type **Web application**:

- Authorized redirect URI: **`https://yardlock-test.<tailnet>.ts.net/auth/callback`** (exactly; also
  `terraform output -raw google_redirect_uri` after apply). Google accepts it: HTTPS, a host name (no IP,
  wildcard or userinfo), and `ts.net` is on the Public Suffix List, which Google requires of the top private
  domain. No authorized JavaScript origin is needed (server-side code flow).
- OAuth consent screen: user type External, publishing status **Testing**, add your Google accounts as
  test users. Authorized domain if asked: `<tailnet>.ts.net`.

Put the client ID in `terraform.tfvars` (`google_client_id`, optionally `google_allowed_emails`) and the
client secret in SSM:

```sh
aws ssm put-parameter --profile priv --region eu-central-1 \
  --name /yardlock/private-test/google-client-secret --type SecureString --value "$(pbpaste)"
```

### 4. OWNER: release images

`.github/workflows/image.yml` builds `ghcr.io/blackwebwolf/yardlock`, `yardlock-scanner` and
`yardlock-devidp` for linux/amd64 + linux/arm64, signs them keyless and attaches SPDX SBOMs, on `v*` tags
only. Decide and push a tag (e.g. `git tag v0.1.0 && git push origin v0.1.0`). If the GHCR packages stay
private, make them public or add an image pull secret to the chart values; the node pulls anonymously.

### 5. AUTOMATED (laptop): verify images, take digests

```sh
TAG=v0.1.0
for img in ghcr.io/blackwebwolf/yardlock ghcr.io/blackwebwolf/yardlock-scanner ghcr.io/blackwebwolf/yardlock-devidp; do
  DIGEST=$(crane digest "$img:$TAG")
  cosign verify "$img@$DIGEST" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --certificate-identity "https://github.com/BlackWebWolf/yardlock/.github/workflows/image.yml@refs/tags/$TAG" >/dev/null
  cosign verify-attestation --type spdxjson "$img@$DIGEST" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --certificate-identity "https://github.com/BlackWebWolf/yardlock/.github/workflows/image.yml@refs/tags/$TAG" >/dev/null
  echo "$img@$DIGEST verified"
done
```

Expected: three `... verified` lines. Copy the digests into `terraform.tfvars` (`gateway_image_digest`,
`scanner_image_digest`, `devidp_image_digest`); the chart only ever pulls by digest.

### 6. OWNER: tfvars

`cp terraform.tfvars.example terraform.tfvars` (gitignored) and fill: `account_id`, `tailnet_domain`, the
three digests, the Google variables (or leave them unset), and the checksums:

- k3s: `sha256sum-arm64.txt` of release `v1.37.3+k3s1` on the k3s GitHub releases page, line `k3s-arm64`.
- Tailscale: `https://pkgs.tailscale.com/stable/tailscale_1.106.4_arm64.tgz.sha256`.

`host-setup.sh` refuses a binary whose checksum differs. `test_identity_provider` defaults to `true`.

### 7. AUTOMATED (laptop) then OWNER: plan, review, apply

```sh
export AWS_PROFILE=priv
terraform init
terraform plan -out=private-test.tfplan      # expect: Plan: 46 to add, 0 to change, 0 to destroy.
```

OWNER reviews the plan ([Expected plan](#expected-plan)) and applies:
`terraform apply private-test.tfplan`. RDS takes ~10 minutes; the instance boots, joins the tailnet and
starts k3s in parallel.

### 8. AUTOMATED (node): host setup and secrets

`aws ssm start-session --target <instance_id>` (`terraform output ssm_session_command`), then:

```sh
sudo tail -f /var/log/yardlock-host-setup.log  # until "== <time> host-setup done; next: render-secrets.sh"
sudo /usr/local/lib/yardlock/render-secrets.sh # after RDS is available
sudo systemctl start yardlock-tls.service      # first certificate
sudo cat /etc/yardlock/values-keys.yaml        # public keys only; copy to the laptop
sudo cat /root/yardlock-admin-token            # into your password manager, then:
sudo shred -u /root/yardlock-admin-token
sudo cat /etc/rancher/k3s/k3s.yaml             # kubeconfig, see step 9
```

Expected from `render-secrets.sh`: `secret/<name> applied` for `yardlock-db-owner`, `yardlock-db`,
`yardlock-{jobs,scan,audit}-db`, `yardlock-session`, `yardlock-oci`, `yardlock-scan-signing-key`,
`yardlock-audit-anchor-key` (first run only), `yardlock-tokens`, `yardlock-test-users` (first run only),
`yardlock-devidp`, `yardlock-oidc`, `yardlock-auth`; `test IdP users generated: ...` on the first run;
`no Google client secret at ...: Google sign-in stays off` when step 3 was skipped; and
`wrote /etc/yardlock/values-keys.yaml (...)`. It is idempotent: re-runs keep the users and keys.
OWNER: delete the auth-key parameter now (`aws ssm delete-parameter --profile priv --name /yardlock/private-test/tailscale-auth-key`).

Keep `values-keys.yaml` durable: anchors stay verifiable only while their public key is trusted. A
replaced instance loses the seeds; generate new ones and keep the old public keys in `trustedKeys`.

### 9. AUTOMATED (laptop): install

Save the kubeconfig as `deploy/terraform/private-test/kubeconfig` (gitignored) with
`server: https://yardlock-test.<tailnet>.ts.net:6443`. It is cluster-admin: treat it as a secret.

```sh
export KUBECONFIG=$PWD/kubeconfig
terraform output -raw helm_values_infra > values-infra.yaml
kubectl -n yardlock create configmap yardlock-policy --from-file=policy.yaml=../../../examples/policy/standard.yaml
kubectl -n yardlock create configmap yardlock-npm-keys --from-file=keys.json=../../local/npm-keys.json
helm install yardlock ../../helm/yardlock -n yardlock --timeout 15m \
  -f values-private-test.yaml -f values-vuln-db-egress.yaml -f values-infra.yaml -f values-keys.yaml
kubectl -n yardlock get pods
```

Expected: `STATUS: deployed` once the post-install `yardlock-vuln-db-seed` Job has downloaded the trivy and
osv databases (5-10 minutes); pods `yardlock-gateway`, `-jobs`, `-worker`, `-devidp` Running and Ready. The
pre-install migrate Job applies the schema as `yardlock_owner` and creates `yardlock_{gateway,jobs,scan,audit}`.
Upgrades: runbooks/upgrade.md with the same four `-f` files.

### 10. AUTOMATED (laptop): smoke and e2e

```sh
H=https://yardlock-test.<tailnet>.ts.net
curl -fsS $H/readyz                                         # ok
kubectl -n yardlock get secret yardlock-test-users -o jsonpath='{.data.passwords}' | base64 -d   # test users
make -C ../../.. e2e-remote YARDLOCK_E2E_URL=$H KUBECONFIG=$PWD/kubeconfig
```

Expected: `e2e: PASS; results in deploy/terraform/private-test/e2e-results (summary.md, *.junit.xml)`.
From a machine outside the tailnet, `curl --max-time 5 https://<instance public IP>` must time out.

## End-to-end suite

`make e2e-remote YARDLOCK_E2E_URL=https://<host>` (`deploy/e2e/run.sh`) with `KUBECONFIG` pointing at the
cluster. It reads the test users from Secret `yardlock-test-users`, runs `deploy/e2e/suite.mjs` (Node 22,
no dependencies), then the Playwright specs in `web/e2e-remote/` (`playwright.remote.config.ts`), and
writes `suite.junit.xml`, `ui.junit.xml`, `suite.md` and `summary.md` into
`deploy/terraform/private-test/e2e-results/` (gitignored).

| Group | What it checks |
|---|---|
| health | `/healthz`, `/readyz`, sign-in providers, feed chain sandbox → staging → prod |
| sign-in | OIDC code flow (PKCE) through the test IdP for alice, bob, carol, dana, eve, grace; groups in `/me` match the API tokens; wrong password refused; logout ends the session |
| users-and-groups | eve sets several groups in one change, narrows the set, grants and removes admin (audited `admin.granted`), unknown group 400, self-change 409, non-admin 403 |
| waiting-for-access | frank (no groups) on `e2e-strict`: `no_groups`, `/auth/pending`, access request, grant, sign-in works, removal takes effect in the live session |
| packages | npm `ms`, Terraform `hashicorp/null`, OCI `busybox`: request → fetch → scan → evaluate → approve in sandbox (outcome names the required scanners), requester cannot promote, promotes_from enforced, bob/carol promote into staging/prod, self-approval 403, non-feed approver 403, grace approves |
| eol | `node:14-alpine` (linux/arm64 manifest) requested into prod is rejected; findings include `eol.os` / `eol.runtime` |
| reject | `hashicorp/time` rejected by bob; preflight `rejected`, requestable again |
| revoke | dana revokes a `kleur` version; requester cannot; preflight `revoked` with who and why; re-request 409 `version_revoked`; tarball no longer served; unknown version `unknown` |
| rules | staging/prod require protected refs for pipelines |
| clients | a Job in namespace `yardlock-e2e` (node, terraform, crane images pinned by digest): `npm install` from sandbox and prod, refused unapproved version; `terraform init` through the sandbox and prod mirrors; `crane digest`/`pull` by tag and by digest, refused unapproved manifest |
| audit | `/audit/verify` ok as eve, 403 as alice; an `audit-anchor` run (verifies the chain against stored anchors, then signs the head) |
| UI | browser sign-in through the IdP form; alice sees her request and no admin pages; eve opens Users & groups; frank sees "No access yet" with his email |

Skipped with a reason: **last admin 409** (the API caller is always another admin; covered by
`internal/auth/pgsession` tests), **pipeline from an unprotected ref** (no CI JWT issuer configured), and
**missing required scanner → review** (every required scanner runs here; covered by `internal/approval`
and `internal/policy` tests).

Upstream traffic per run is small: a handful of npm packuments and tarballs, two Terraform provider
zips (~5 MB each, arm64), busybox (~2 MB) and one node:14-alpine platform image (~40 MB).

Re-runs are idempotent: versions already approved are reused. Revocation is permanent (ADR 0004) and there
is no delete API, so **cleanup is revoke-only**: `make e2e-remote-cleanup YARDLOCK_E2E_URL=...` revokes every
version the suite approved (recorded in `e2e-results/state.json`); the next run moves to the next candidate
versions listed in `deploy/e2e/suite.mjs`. Each run also revokes one `kleur` version (21 exist).

Locally: `make e2e-local-up` starts a second compose stack (project `yl-e2e`, port 9443, tag `e2e`, own
state and volumes, trivy/osv DBs copied read-only from the main stack's volume), `make e2e-local` runs the
same suite against it (clients run in its `clients` container), `make e2e-local-down` deletes it. The stack
of `make local-up` is never touched.

## Destroy

1. `helm uninstall yardlock -n yardlock` (optional; the instance goes anyway). The vuln-DB PVC has
   `helm.sh/resource-policy: keep`; it dies with the instance.
2. Turn off deletion protection: set `deletion_protection = false` in `main.tf`, `terraform apply`.
3. Empty both buckets including every version (`force_destroy` is off on purpose). The anchors bucket needs
   a principal with `s3:BypassGovernanceRetention` (an admin, not the host role) and the
   `x-amz-bypass-governance-retention: true` header, e.g. `aws s3api delete-objects --bypass-governance-retention`
   over `list-object-versions` output; or wait 7 days after the last anchor and delete normally.
4. `terraform destroy`. RDS writes the final snapshot `yardlock-private-test-final` (delete it by hand when
   no longer needed: ~$0.095/GB-month). The CMK enters its 7-day pending deletion window.
5. Delete the SSM parameters `/yardlock/private-test/tailscale-auth-key` (if still present) and
   `/yardlock/private-test/google-client-secret`, delete the Google OAuth client, remove the node from the
   tailnet, and delete the local `kubeconfig`, `values-*.yaml` (except `values-private-test.yaml` and
   `values-vuln-db-egress.yaml`), `e2e-results/` and state.

## Monthly cost (eu-central-1, on-demand list prices, approximate)

| Item | Basis | USD/month |
|---|---|---|
| EC2 `t4g.large` | 730 h × $0.0768 | ~56.06 |
| EBS gp3 40 GB | ~$0.0952/GB | ~3.81 |
| Public IPv4 | 730 h × $0.005 | 3.65 |
| RDS `db.t4g.micro` Single-AZ | 730 h × ~$0.019 | ~13.90 |
| RDS gp3 20 GB | ~$0.137/GB | ~2.75 |
| RDS backups (7 d) | free up to the DB size | ~0 |
| S3 (both buckets, a few GB) | ~$0.0245/GB + requests | < 1 |
| KMS CMK | $1 + rotations + requests (bucket keys) | ~1–3 |
| SSM parameters (standard) | free | 0 |
| Data transfer (vuln DBs ~0.5 GB/day, upstream fetches are inbound) | inbound free; first 100 GB out free | ~0 |
| NAT gateway / interface endpoints | none (see Design) | 0 |
| **Total** | | **~$82** |

`t4g.medium`/30 GB would be ~$53 ([Sizing](#sizing)). Stopping the instance when idle saves the EC2 and
public-IPv4 lines; EBS keeps billing. RDS can be stopped for up to 7 days at a time.

## Expected plan

`terraform plan` (2026-12-12, profile `priv`, local backend, placeholder checksums/digests/tailnet,
`google_client_id` set): **46 to add, 0 to change, 0 to destroy.** `instance_type = "t4g.large"`,
`root_block_device.volume_size = 40`. No secret values appear: `password_wo` / `value_wo` show as
`(write-only attribute)`; three IAM policy documents are read during apply. The Google client secret and
the test IdP users never reach Terraform.

- KMS: `aws_kms_key.main`, `aws_kms_alias.main`
- Network: `aws_vpc.main`, `aws_default_security_group.main`, `aws_internet_gateway.main`,
  `aws_subnet.public`, `aws_subnet.private[0..1]`, `aws_route_table.public`, `aws_route_table.private`,
  `aws_route.public_internet`, `aws_route_table_association.public`,
  `aws_route_table_association.private[0..1]`, `aws_vpc_endpoint.s3`
- Security groups: `aws_security_group.host`, `aws_vpc_security_group_egress_rule.host_all`,
  `aws_security_group.db`, `aws_vpc_security_group_ingress_rule.db_from_host`
- RDS: `aws_db_subnet_group.main`, `aws_db_parameter_group.main`, `aws_db_instance.main`
- SSM: `aws_ssm_parameter.db_password["owner|gateway|jobs|scan|audit"]` (5),
  `aws_ssm_parameter.db_endpoint`
- S3: `aws_s3_bucket.blobs`, `aws_s3_bucket.anchors`, and per bucket (×2):
  `aws_s3_bucket_public_access_block.this`, `aws_s3_bucket_ownership_controls.this`,
  `aws_s3_bucket_versioning.this`, `aws_s3_bucket_server_side_encryption_configuration.this`,
  `aws_s3_bucket_policy.this`; plus `aws_s3_bucket_lifecycle_configuration.blobs`,
  `aws_s3_bucket_object_lock_configuration.anchors`
- IAM: `aws_iam_role.host`, `aws_iam_role_policy.host`, `aws_iam_instance_profile.host`
- EC2: `aws_instance.host` (AMI `ami-0dccbb0cffb0012ff`, Ubuntu 24.04 build 20261205 arm64)

## Rotating DB passwords

Bump `db_password_version`, apply, then run `render-secrets.sh` and `helm upgrade` (the migrate hook sets
the new role passwords), then restart the Deployments (runbooks/key-rotation.md).

## Porting to fixly EKS

- **IRSA per role** instead of the instance role: gateway SA (also used by jobs and migrate) → RW on
  `quarantine/*` + `approved/*`; worker SA → `s3:GetObject` on `quarantine/*` only; audit-anchor SA →
  `GetObject`/`PutObject` on `audit-anchors/*` + `ListBucket`, nothing else may touch that prefix. The chart
  already takes `*.serviceAccount.annotations` (`eks.amazonaws.com/role-arn`). Drop
  `bootstrap/yardlock-host.yaml` (the IMDS NetworkPolicy) and block IMDS for pods (hop limit 1 on nodes).
- **Object Lock COMPLIANCE** on the anchors bucket with a real retention (ADR 0005), and
  `config.auditAnchor.retention` if per-object retention is wanted.
- **fixly-infra layout:** a `modules/yardlock` module (buckets, KMS, IRSA roles, RDS/Aurora database and
  owner role) instantiated per env under `terragrunt/<env>/`; roll staging first, then prod. No hand-rolled
  VPC: use the existing EKS VPC and its private subnets.
- **Secrets:** the cluster's external-secrets operator instead of `render-secrets.sh` (DSNs from Secrets
  Manager/SSM, keys generated once and stored there); keep the one-Secret-per-role rule (the chart enforces it).
- **Ingress:** the cluster's ingress controller/ALB and DNS via external-dns; set
  `networkPolicy.ingressController.namespaceLabels` to that controller's namespace.
- **Scanners:** `vulnDbUpdate` with an EBS/EFS PVC, or a mirrored vuln-DB image (`worker.vulnDbArtifact`)
  with `vulnDbMirrorCIDRs`; tighten `vulnDbUpdateCIDRs` to an egress proxy if one exists.
- **Sign-in:** the company IdP only; `testIdentityProvider` stays off and `environment` unset.
- HPA/PDB/replicas back to chart defaults; `worker.keda` if KEDA runs in the cluster.

## Sessions

UI sessions are server-side (table `sessions`, migration 0010). The test IdP and Google both issue refresh
tokens; group membership is re-read every 5 minutes. Sessions last 12h, idle 1h (`config.session`).
`config.adminGroups` may end a user's sessions with `POST /api/v1/admin/sessions/revoke`.
