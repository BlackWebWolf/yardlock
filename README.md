# Yardlock

Approved-version package gateway: one pull-through cache for Terraform providers, npm, Docker/OCI images,
Go modules, Helm charts and raw binaries that serves **only versions someone approved**. Blobs in S3,
metadata in PostgreSQL, a UI to request versions, and an automated security scan on every request.

See `docs/product.md` (what we build) and `docs/decisions.md` (fixed decisions for contributors and agents).

Deploying: `docs/deploy/kubernetes.md` (Helm chart, any cluster) and `docs/deploy/eks.md`.
