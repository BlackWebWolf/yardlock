# Deploying on ECS Fargate (planned)

Status: **planned**, not implemented or tested. No task definitions or Terraform ship in this repo; this is
the intended design so that teams without Kubernetes can run Yardlock. Prerequisites (PostgreSQL roles, S3
buckets incl. the Object Lock anchors bucket, keys, sizing) are the same as in [kubernetes.md](kubernetes.md);
the IAM policies are those of [eks.md](eks.md#permission-policies), used as task roles.

| Piece | Design |
|---|---|
| Services | `gateway` (2+ tasks, `yardlock serve`), `jobs` (1 task, `yardlock worker --role=jobs`), `worker` (1+ tasks, scanner image, `yardlock worker --role=scan`); each its own task role (gateway/jobs share one, as on Kubernetes) |
| One-off tasks | `migrate` run before each deployment (owner DSN); `audit anchor` and `vuln-db update` as EventBridge Scheduler tasks with their own roles |
| Config | the `YARDLOCK_*` environment of the chart (`internal/config`); DSNs and keys from Secrets Manager / SSM via the task definition's `secrets`; policy and feeds files from S3 or baked into a config image |
| Vuln DB | EFS access point: the `vuln-db update` task mounts it read-write, the scan worker read-only; the worker's security group has no internet egress |
| Network | private subnets, no public IPs; security groups per service (worker: Postgres + S3 endpoint only); S3 gateway endpoint; NAT or egress proxy for upstream registries |
| Entry | internal ALB (HTTPS, ACM) in front of the gateway; optionally Cloudflare Tunnel (`cloudflared` as a sidecar or service) with Cloudflare Access for the UI, package API paths exempt and token-authenticated |
| Observability | CloudWatch Logs per service; Prometheus metrics on the metrics port via ADOT if needed |

Open points: replacing the chart's NetworkPolicies with security groups only (no per-pod CIDR egress lists
for the vuln-DB refresh beyond SG rules), and an e2e target for `make e2e-remote` (the client Job becomes a
one-off task).
