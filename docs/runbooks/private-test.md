# Private test deployment (k3s on EC2, Tailscale, RDS, S3)

One EC2 instance runs k3s and the unmodified Helm chart; RDS PostgreSQL 16 holds the catalog, two S3
buckets hold blobs and audit anchors. Nothing listens on the internet: the instance's security group has
no inbound rules, the app and the k3s API are reachable only over Tailscale, and SSM Session Manager is
the break-glass shell (no SSH key exists). Code: `deploy/terraform/private-test/`.

Target: AWS account behind CLI profile `priv`, `eu-central-1`. The provider refuses any other account
(`allowed_account_ids`) and any profile other than `priv` (variable validation).

## Design

| Piece | Choice |
|---|---|
| Network | New VPC `10.70.0.0/16` (clear of k3s `10.42/16`, `10.43/16`, Tailscale `100.64/10` and the account's existing VPCs). One public subnet (1a) for the instance, two private subnets (1a, 1b) for RDS, S3 gateway endpoint, no NAT, IPv4 only. The default SG is emptied. |
| Why no NAT | The host needs real internet egress anyway (Tailscale, GHCR, npm/Terraform/OCI upstreams, Ubuntu updates), so "NAT-less with interface endpoints" does not work on its own. A public IPv4 address with zero inbound rules costs ~$3.65/month; a NAT gateway ~$38/month plus $0.052/GB; interface endpoints (ssm, ssmmessages, ec2messages, sts) ~$8.80/month each and still need the NAT. The S3 gateway endpoint is free and keeps blob traffic off the internet path. |
| Host | `t4g.medium` (arm64), Ubuntu 24.04 by dated SSM parameter (`/aws/service/canonical/ubuntu/server/24.04/stable/20261205/<arch>/hvm/ebs-gp3/ami-id`), 30 GB gp3 encrypted with the CMK, IMDSv2 only (hop limit 2), CPU credits `standard` (no surprise unlimited-credit charges). |
| k3s | `v1.37.3+k3s1`, binary checked against a pinned SHA-256 (no `curl \| sh`), secrets encryption at rest on, bundled Traefik + ServiceLB (ports 80/443 on the host, open to the tailnet only), NetworkPolicy enforced by kube-router. |
| Tailscale | `1.106.4` from the static tarball, pinned SHA-256. Auth key read at boot from SSM. `--ssh=false`, no routes, no exit node, AWS DNS kept; `tailscale serve reset` and `tailscale funnel reset` run on every boot. |
| TLS | `tailscale cert` for `<hostname>.<tailnet>.ts.net` into Secret `yardlock-tls`, refreshed daily by a systemd timer. Certificate names are public in CT logs (the hostname leaks, not access). |
| RDS | PostgreSQL 16.16, `db.t4g.micro`, 20 GB gp3, CMK-encrypted, private subnets, SG ingress 5432 from the host SG only, `rds.force_ssl=1`, 7-day backups, deletion protection, final snapshot on delete, no auto minor upgrades. Master user `yardlock_owner` = the schema owner migrate runs as. |
| S3 | `yardlock-private-test-blobs-<account>` (`quarantine/`, `approved/`) and `yardlock-private-test-anchors-<account>` (`audit-anchors/`). Both: SSE-KMS with the CMK + bucket key, all public access blocked, BucketOwnerEnforced, versioning, TLS-only policy. Blobs: noncurrent versions expire after 30 days, incomplete uploads after 7. Anchors: Object Lock **GOVERNANCE, 7 days** default retention. |
| KMS | One CMK (`alias/yardlock-private-test`), yearly rotation, 7-day deletion window. Encrypts S3, RDS, EBS and the SSM parameters. |
| Secrets | DB passwords: Terraform `ephemeral "random_password"` written with write-only attributes (`password_wo`, `value_wo`) into RDS and SSM SecureStrings `/yardlock/private-test/db/{owner,gateway,jobs,scan,audit}-password`. They are in neither the state nor the plan. Session/OCI keys, the scan and anchor Ed25519 seeds and the admin API token are generated on the host by `bootstrap/render-secrets.sh` straight into k8s Secrets (k3s encrypts them at rest). |

### Deviations from the production design (accepted for a test env)

- **GOVERNANCE instead of COMPLIANCE Object Lock** (ADR 0005 addendum asks for compliance). Compliance
  objects cannot be deleted by anyone, root included, until retention ends, so the test bucket could not be
  torn down. Keep `config.auditAnchor.retention` empty: a per-object retention is written in COMPLIANCE mode.
- **One IAM identity for every pod.** All pods get the instance role through IMDS. On k3s there is no IRSA,
  so ADR 0006 (scan worker reads `quarantine/` only) and the ADR 0005 addendum (only the anchor job may
  write `audit-anchors/`) are **not enforced at the IAM layer here**: a compromised scanner can read and
  write `approved/` and write anchors. What still holds: DB role separation (per-role DSNs and Postgres
  grants), signed verdicts, NetworkPolicies, and the bucket policy that denies the role any delete, retention
  change or governance bypass on the anchors bucket.
- **No trivy/osv.** There is no vuln-DB mirror image yet; the `vuln-db` init container runs the scanner image
  with `version` (a no-op) and the scanners are `integrity` + `npm-heuristics` only.
- **Single replicas, no HPA/PDB** (one 2-vCPU node).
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

The Tailscale auth key parameter (encrypted with the AWS-managed `aws/ssm` key) is readable through the
`/yardlock/private-test/*` statement; `aws/ssm` allows decrypt via SSM for account principals.

## Prerequisites

1. Tools: Terraform **1.14.1** exactly (`required_version`), Helm 4.0.x (tested 4.0.4), `kubectl`, `cosign`
   2.x, AWS CLI with profile `priv`, Session Manager plugin, Tailscale on your laptop.
2. **Release images.** `.github/workflows/image.yml` pushes on `v*` tags only, and no tag exists yet. It
   also builds **linux/amd64 only** (no `platforms:` on `docker/build-push-action`). A `t4g.medium` is arm64,
   so either add `platforms: linux/amd64,linux/arm64` to both release builds (the Dockerfile's scanner stage
   already handles `TARGETARCH=arm64`) and cut a tag, or set `instance_type = "t3.medium"` (amd64, ~$7/month
   more). The AMI and k3s/Tailscale binaries follow the instance type's architecture automatically; the
   checksums do not, re-take them for the other arch.
3. **Tailnet.** MagicDNS and HTTPS certificates enabled (admin console > DNS). Add a tag (e.g.
   `tag:yardlock-test`) owned by you, ACLs that let only your devices reach it on 443/6443, and no
   `funnel` node attribute for it.
4. **Tailscale auth key → SSM** (by hand; Terraform never sees it). Create a reusable=false,
   pre-approved, tagged (`tag:yardlock-test`) auth key with a short expiry, then:

   ```sh
   aws ssm put-parameter --profile priv --region eu-central-1 \
     --name /yardlock/private-test/tailscale-auth-key --type SecureString \
     --value "$(pbpaste)"    # paste from the admin console; keeps it out of shell history
   ```

   The key is only needed for the first `tailscale up`; delete the parameter once the node is on the
   tailnet (node state lives in `/var/lib/tailscale`). A rebuilt instance needs a new key.
5. `deploy/terraform/private-test/terraform.tfvars` (gitignored) from `terraform.tfvars.example`:
   account id, tailnet domain, image digests, and the two checksums:
   - k3s: `sha256sum-arm64.txt` of release `v1.37.3+k3s1` on the k3s GitHub releases page, line `k3s-arm64`
     (amd64: `sha256sum-amd64.txt`, line `k3s`).
   - Tailscale: `https://pkgs.tailscale.com/stable/tailscale_1.106.4_arm64.tgz.sha256`.

   `host-setup.sh` refuses to install a binary whose checksum differs.

### Images (verify before anything else)

```sh
TAG=v0.1.0
for img in ghcr.io/blackwebwolf/yardlock ghcr.io/blackwebwolf/yardlock-scanner; do
  DIGEST=$(crane digest "$img:$TAG")   # or: docker buildx imagetools inspect --format '{{json .Manifest.Digest}}'
  cosign verify "$img@$DIGEST" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --certificate-identity "https://github.com/BlackWebWolf/yardlock/.github/workflows/image.yml@refs/tags/$TAG"
  cosign verify-attestation --type spdxjson "$img@$DIGEST" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --certificate-identity "https://github.com/BlackWebWolf/yardlock/.github/workflows/image.yml@refs/tags/$TAG" >/dev/null
  echo "$img@$DIGEST verified"
done
```

Put the verified digests in `terraform.tfvars`; Terraform passes them into the Helm overlay, so the chart
only ever pulls by digest.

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

## Plan / apply / destroy order

Providers are pinned exactly (`hashicorp/aws 6.74.0`, `hashicorp/random 3.9.1`) and
`.terraform.lock.hcl` carries hashes for `darwin_arm64`, `linux_amd64` and `linux_arm64`. `aws 6.75.0`
(published 2026-12-03) is deliberately skipped: it landed two days before HCSEC-2026-64 was detected;
re-check the advisory's affected range before bumping. After a bump, regenerate the lock with
`terraform providers lock -platform=darwin_arm64 -platform=linux_amd64 -platform=linux_arm64`.

```sh
cd deploy/terraform/private-test
export AWS_PROFILE=priv
terraform init
terraform plan -out=private-test.tfplan
terraform apply private-test.tfplan          # only after an explicit go-ahead
```

One apply creates everything; RDS takes ~10 minutes. The instance does not wait for RDS (it reads the
endpoint from SSM later), so it boots, joins the tailnet and starts k3s in parallel.

Rotating DB passwords: bump `db_password_version`, apply, then run `render-secrets.sh` and `helm upgrade`
(the migrate hook sets the new role passwords), then restart the Deployments (runbooks/key-rotation.md).

## First login

1. Watch the boot: `aws ssm start-session --target <instance_id>` (see `terraform output ssm_session_command`),
   then `sudo tail -f /var/log/yardlock-host-setup.log` until `host-setup done`. The node appears in the
   tailnet as `yardlock-test`; delete the auth-key parameter now.
2. Secrets (in the same SSM session, after RDS is `available`):

   ```sh
   sudo /usr/local/lib/yardlock/render-secrets.sh
   sudo cat /etc/yardlock/values-keys.yaml       # public keys only; copy it to the laptop
   sudo cat /root/yardlock-admin-token           # copy into your password manager, then:
   sudo shred -u /root/yardlock-admin-token
   sudo systemctl start yardlock-tls.service     # first certificate (needs the tailnet HTTPS setting)
   ```

   Keep `values-keys.yaml` somewhere durable: anchors stay verifiable only while their public key is
   trusted. If the instance is replaced, the seeds are gone; generate new ones and keep the old public
   keys in `trustedKeys`.
3. kubeconfig over the tailnet (in the SSM session, `sudo cat /etc/rancher/k3s/k3s.yaml`), save it on the
   laptop as `deploy/terraform/private-test/kubeconfig` (gitignored) with
   `server: https://yardlock-test.<tailnet>.ts.net:6443`. It is cluster-admin: treat it as a secret.
4. Policy and install from the laptop:

   ```sh
   export KUBECONFIG=$PWD/kubeconfig
   terraform output -raw helm_values_infra > values-infra.yaml
   kubectl -n yardlock create configmap yardlock-policy \
     --from-file=policy.yaml=../../../examples/policy/standard.yaml
   helm install yardlock ../../helm/yardlock -n yardlock \
     -f values-private-test.yaml -f values-infra.yaml -f values-keys.yaml
   ```

   The `pre-install` migrate Job runs as `yardlock_owner`, applies the schema and creates
   `yardlock_{gateway,jobs,scan,audit}` with the passwords from their DSN Secrets. Upgrades:
   runbooks/upgrade.md with the same three `-f` files.

## Smoke test

```sh
H=https://yardlock-test.<tailnet>.ts.net
TOKEN=...   # admin API token
curl -fsS $H/healthz && curl -fsS $H/readyz
curl -fsS -H "Authorization: Bearer $TOKEN" $H/api/v1/me
kubectl -n yardlock get pods                                  # gateway, jobs, worker Ready
kubectl -n yardlock logs deploy/yardlock-gateway | grep -c 'owns audit_events'   # expect 0
kubectl -n yardlock create job --from=cronjob/yardlock-audit-anchor anchor-now
kubectl -n yardlock wait --for=condition=complete job/anchor-now --timeout=5m
aws s3 ls s3://yardlock-private-test-anchors-<account>/audit-anchors/ --profile priv
```

Then point a test Terraform config at the `sandbox` feed (`docs/clients/terraform.md`) and run
`terraform init`; the first request returns the not-found error with `X-Yardlock-Request-URL`, approve it,
re-run. From a machine outside the tailnet, `curl --max-time 5 https://<instance public IP>` must time out.

## Destroy

1. `helm uninstall yardlock -n yardlock` (optional; the instance goes anyway).
2. Turn off deletion protection: set `deletion_protection = false` in `main.tf`, `terraform apply`.
3. Empty both buckets including every version (`force_destroy` is off on purpose). The anchors bucket needs
   a principal with `s3:BypassGovernanceRetention` (an admin, not the host role) and the
   `x-amz-bypass-governance-retention: true` header, e.g. `aws s3api delete-objects --bypass-governance-retention`
   over `list-object-versions` output; or wait 7 days after the last anchor and delete normally.
4. `terraform destroy`. RDS writes the final snapshot `yardlock-private-test-final` (delete it by hand when
   no longer needed: ~$0.095/GB-month). The CMK enters its 7-day pending deletion window; RDS automated
   backups are removed with the instance.
5. Delete `/yardlock/private-test/tailscale-auth-key` if still present, remove the node from the tailnet,
   and delete the local `kubeconfig`, `values-*.yaml` and state.

## Monthly cost (eu-central-1, on-demand list prices, approximate)

| Item | Basis | USD/month |
|---|---|---|
| EC2 `t4g.medium` | 730 h × ~$0.0384 | ~28.00 |
| EBS gp3 30 GB | ~$0.0952/GB | ~2.90 |
| Public IPv4 | 730 h × $0.005 | 3.65 |
| RDS `db.t4g.micro` Single-AZ | 730 h × ~$0.019 | ~13.90 |
| RDS gp3 20 GB | ~$0.137/GB | ~2.75 |
| RDS backups (7 d) | free up to the DB size | ~0 |
| S3 (both buckets, a few GB) | ~$0.0245/GB + requests | < 1 |
| KMS CMK | $1 + rotations (+$1 each, max 2) + requests (bucket keys) | ~1–3 |
| SSM parameters (standard) | free | 0 |
| Data out (Tailscale DERP, upstream fetches are inbound) | first 100 GB/month free | ~0 |
| NAT gateway / interface endpoints | none (see Design) | 0 |
| **Total** | | **~$53** |

Stopping the instance when idle saves the EC2 and public-IPv4 lines (the auto-assigned address is released
on stop; Tailscale does not care). EBS keeps billing. RDS can be stopped for up to 7 days at a time.

## Expected plan

`terraform plan` (2026-12-09, profile `priv`, local backend, placeholder checksums/digests/tailnet):
**46 to add, 0 to change, 0 to destroy.** No secret values appear: `password_wo` / `value_wo` show as
`(write-only attribute)`; three IAM policy documents are read during apply.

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
- **Scanners:** build and mirror the vuln-DB image, re-enable `trivy`/`osv`, set `vulnDbMirrorCIDRs`.
- HPA/PDB/replicas back to chart defaults; `worker.keda` if KEDA runs in the cluster.

## UI login (optional)

Not configured in this install. To enable OIDC login set `config.oidc.issuer`/`clientId` and the `oidc-client-secret` and
`yardlock-session` secrets (`render-secrets.sh` already creates the session key). UI sessions are server-side (table
`sessions`, migration 0010): the IdP client must allow the `refresh_token` grant and the `offline_access` scope, because
group membership is re-read with the refresh token every 5 minutes and a login without one is refused. Sessions last
12h, idle 1h (`config.session`). `config.adminGroups` may end a user's sessions with `POST /api/v1/admin/sessions/revoke`.
No new secret is needed.
