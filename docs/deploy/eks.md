# Deploying on Amazon EKS

EKS specifics on top of [kubernetes.md](kubernetes.md). Infrastructure code (VPC, RDS, buckets, KMS, IAM,
cluster) is yours; nothing here is tied to an account. Start from
`deploy/helm/yardlock/examples/values-eks-example.yaml` and replace every `<placeholder>`.

The example enables every format, lists the checks that `examples/policy/standard.yaml` requires for them
(`eol` for OCI images, `trivy-config` for Helm charts) and declares the feeds `sandbox`, `staging` and `prod`. Rename
its groups to the ones your identity provider sends. If you drop a check from `config.scan.scanners`, drop the
format it covers too, or change the policy; otherwise nothing of that format auto-approves.

## Cluster add-ons

- **Amazon VPC CNI with network policy enforcement** (add-on configuration `{"enableNetworkPolicy": "true"}`),
  or another CNI that enforces NetworkPolicy. Without it the chart's policies are inert.
- **EKS Pod Identity Agent** add-on (or an IAM OIDC provider for IRSA).
- **AWS Load Balancer Controller** for an ALB Ingress, and the **EBS CSI driver** for the vuln-DB PVC.

## AWS resources

| Resource | Notes |
|---|---|
| RDS PostgreSQL 16 | private subnets, SG ingress 5432 from the node/pod security group, `rds.force_ssl=1`, backups on. The master user can be the schema owner (`CREATEROLE`, not superuser on RDS) |
| S3 blobs bucket | SSE-S3 or SSE-KMS, public access blocked, `BucketOwnerEnforced`, versioning, TLS-only bucket policy, lifecycle for noncurrent versions and incomplete uploads |
| S3 anchors bucket | as above plus **Object Lock** (COMPLIANCE default retention in production; GOVERNANCE only for throwaway test installs) |
| KMS key | optional; S3 (and RDS/EBS) encryption |
| S3 gateway endpoint | keeps blob traffic in the VPC; its prefix list CIDRs go into `networkPolicy.s3CIDRs` |
| ACM certificate | for the ALB listener (`alb.ingress.kubernetes.io/certificate-arn`) |

Fill `networkPolicy.postgresCIDRs` with the RDS subnets and `s3CIDRs` with
`aws ec2 describe-managed-prefix-lists --filters Name=prefix-list-name,Values=com.amazonaws.<region>.s3`
(then `get-managed-prefix-list-entries`).

## IAM: three identities

| Service account (release `yardlock`) | Used by | Access |
|---|---|---|
| `yardlock-gateway` | gateway, jobs, migrate | blobs `quarantine/*` + `approved/*` read/write |
| `yardlock-worker` | scan worker | blobs `quarantine/*` read only (ADR 0006) |
| `yardlock-audit-anchor` | audit-anchor CronJob | anchors `audit-anchors/*` read/write, no delete (ADR 0005) |

The vuln-DB refresh and the test IdP run without a service account token and get no AWS credentials.

### Permission policies

Gateway (`<blobs-bucket>`; drop the KMS statement without SSE-KMS):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {"Sid": "List", "Effect": "Allow", "Action": "s3:ListBucket", "Resource": "arn:aws:s3:::<blobs-bucket>"},
    {"Sid": "Objects", "Effect": "Allow",
     "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:AbortMultipartUpload"],
     "Resource": ["arn:aws:s3:::<blobs-bucket>/quarantine/*", "arn:aws:s3:::<blobs-bucket>/approved/*"]},
    {"Sid": "Kms", "Effect": "Allow", "Action": ["kms:Decrypt", "kms:GenerateDataKey"],
     "Resource": "arn:aws:kms:<region>:<account-id>:key/<key-id>",
     "Condition": {"StringEquals": {"kms:ViaService": "s3.<region>.amazonaws.com"}}}
  ]
}
```

Scan worker:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {"Sid": "Read", "Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::<blobs-bucket>/quarantine/*"},
    {"Sid": "Kms", "Effect": "Allow", "Action": "kms:Decrypt",
     "Resource": "arn:aws:kms:<region>:<account-id>:key/<key-id>",
     "Condition": {"StringEquals": {"kms:ViaService": "s3.<region>.amazonaws.com"}}}
  ]
}
```

The gateway policy already covers blob GC in the jobs pod (`s3:ListBucket`, `s3:DeleteObject`); with bucket
versioning, add a `NoncurrentVersionExpiration` lifecycle rule so deleted blobs are actually reclaimed.

The scan worker needs only `s3:GetObject` on `quarantine/*`; `s3:ListBucket` is optional (without it a missing key answers 403 instead of 404, which its readiness probe accepts).

Audit anchor (add `s3:PutObjectRetention` only if `config.auditAnchor.retention` is set):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {"Sid": "List", "Effect": "Allow", "Action": "s3:ListBucket", "Resource": "arn:aws:s3:::<anchors-bucket>",
     "Condition": {"StringLike": {"s3:prefix": "audit-anchors/*"}}},
    {"Sid": "Objects", "Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
     "Resource": "arn:aws:s3:::<anchors-bucket>/audit-anchors/*"},
    {"Sid": "Kms", "Effect": "Allow", "Action": ["kms:Decrypt", "kms:GenerateDataKey"],
     "Resource": "arn:aws:kms:<region>:<account-id>:key/<key-id>",
     "Condition": {"StringEquals": {"kms:ViaService": "s3.<region>.amazonaws.com"}}}
  ]
}
```

Add a deny to the anchors bucket policy for every principal except your break-glass role:
`s3:BypassGovernanceRetention`, `s3:DeleteObject`, `s3:DeleteObjectVersion`, `s3:PutObjectLegalHold`,
`s3:PutBucketObjectLockConfiguration`, `s3:PutLifecycleConfiguration`, `s3:PutBucketPolicy`,
`s3:PutBucketVersioning`.

### Option A: EKS Pod Identity (recommended)

Trust policy of each role:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": {"Service": "pods.eks.amazonaws.com"},
    "Action": ["sts:AssumeRole", "sts:TagSession"],
    "Condition": {"StringEquals": {"aws:SourceAccount": "<account-id>"}}
  }]
}
```

Associate each role with its service account
(`aws eks create-pod-identity-association --cluster-name <cluster> --namespace yardlock --service-account yardlock-gateway --role-arn <role-arn>`,
same for `yardlock-worker` and `yardlock-audit-anchor`). No chart annotations are needed. The SDK fetches
credentials from the node-local agent at `169.254.170.23:80`, so allow it in `networkPolicy.extraEgress`
(the EKS example does).

The chart's service accounts set `automountServiceAccountToken: false` on the account and the pods. Pod
Identity and IRSA inject their own projected token volume, so this is unaffected.

### Option B: IRSA

Trust policy (one per role, `sub` matching its service account):

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": {"Federated": "arn:aws:iam::<account-id>:oidc-provider/oidc.eks.<region>.amazonaws.com/id/<oidc-id>"},
    "Action": "sts:AssumeRoleWithWebIdentity",
    "Condition": {"StringEquals": {
      "oidc.eks.<region>.amazonaws.com/id/<oidc-id>:sub": "system:serviceaccount:yardlock:yardlock-gateway",
      "oidc.eks.<region>.amazonaws.com/id/<oidc-id>:aud": "sts.amazonaws.com"
    }}
  }]
}
```

Annotate the service accounts:

```yaml
gateway:
  serviceAccount: {annotations: {eks.amazonaws.com/role-arn: "arn:aws:iam::<account-id>:role/<gateway-role>"}}
worker:
  serviceAccount: {annotations: {eks.amazonaws.com/role-arn: "arn:aws:iam::<account-id>:role/<scan-role>"}}
auditAnchor:
  serviceAccount: {annotations: {eks.amazonaws.com/role-arn: "arn:aws:iam::<account-id>:role/<anchor-role>"}}
```

`serviceAccount.labels` is available per component too. With IRSA the pods call STS: replace the Pod
Identity rule in `networkPolicy.extraEgress` with 443 to an STS interface endpoint (its subnet CIDRs) or to
`0.0.0.0/0`.

Do not rely on the node instance role: every pod on the node would share it, which defeats ADR 0006 and the
anchor separation. Keep IMDS unreachable from pods (IMDSv2 hop limit 1 on the nodes).

## Storage

The vuln-DB PVC uses the cluster default StorageClass unless `vulnDbUpdate.persistence.storageClassName` is
set. A gp3 class for the EBS CSI driver:

```yaml
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata:
  name: gp3
provisioner: ebs.csi.aws.com
parameters: {type: gp3, encrypted: "true"}   # add kmsKeyId: <key-arn> for a customer key
volumeBindingMode: WaitForFirstConsumer
reclaimPolicy: Delete
allowVolumeExpansion: true
```

EBS volumes are zonal and `ReadWriteOnce`: the worker and the refresh pods land in the PVC's zone and share
its node. For several workers across nodes, use `worker.vulnDbArtifact` or an EFS (`ReadWriteMany`) class.

## Private access

- **Internal ALB** (the EKS example): `alb.ingress.kubernetes.io/scheme: internal`, target type `ip`, an ACM
  certificate, and a private DNS record (Route 53 private zone or ExternalDNS). Reached over VPN, Direct
  Connect, or peering. `networkPolicy.ingressController.cidrs` must contain the VPC CIDR (the ALB connects
  from its ENIs), and the `group.name` annotation keeps the gateway and test IdP Ingresses on one ALB. A test
  install also needs an `extraEgress` rule to the ALB (VPC CIDR, 443): the gateway calls the test IdP
  through its own public URL.
- **Tailscale Kubernetes operator**: `gateway.ingress.className: tailscale`, `hosts: [{host: yardlock}]`,
  `tls: [{hosts: [yardlock]}]`, `config.publicUrl: https://yardlock.<tailnet>.ts.net`, and
  `networkPolicy.ingressController.namespaceLabels: {kubernetes.io/metadata.name: tailscale}`. The operator
  issues the certificate; certificate names are public in CT logs.
- **Cloudflare Tunnel + Access**: `cloudflared` as a Deployment pointing at the gateway Service; exempt the
  package API paths from Access (see [kubernetes.md](kubernetes.md#ingress-and-tls)).

## Sizing

One `m7g.large` / `t4g.large` (2 vCPU, 8 GiB, arm64) or the amd64 equivalent runs a small install with the
EKS example's requests and limits ([kubernetes.md](kubernetes.md#sizing)). Node disk: 40 GB.
