# Yardlock — product summary

## Problem
Builds pull dependencies straight from public registries. A compromised upstream release (e.g. HashiCorp
HCSEC-2026-64, CI/signing compromise detected 2026-12-05) reaches production automatically. Approval/age-gating
exists only in paid tiers (Artifactory Curation, Nexus Firewall). Yardlock is that layer, open source.

## Core concepts
- Upstream: public source (registry.terraform.io, registry.npmjs.org, Docker Hub, ghcr.io, proxy.golang.org, HTTPS URL).
- Package: named artifact in one format (`hashicorp/aws`, `npm:lodash`, `docker.io/alpine/terragrunt`).
- Version: one immutable release, pinned by content digest at first fetch.
- Feed: named view (`prod`, `staging`, `sandbox`) with its own policy; clients point at a feed.
- Request: ask to approve one version (or a batch) into feeds; carries requester, reason, scan result, decision.
- Scan: integrity/signature, vulnerabilities (Trivy, OSV), npm heuristics, release age, licence.
- Policy: rules deciding auto-approve / needs review / reject / hold, and approval expiry.

## Version lifecycle
Discovered -> Requested -> Quarantined(scanning) -> Approved (served) | NeedsReview | Rejected.
NeedsReview -> Approved | Rejected. Approved -> Expired (expiry date) | Revoked (advisory).
Only Approved versions appear in a feed's metadata or blobs.

## Formats (MVP)
| Format | Client config | Protocol |
|---|---|---|
| Terraform providers | `provider_installation { network_mirror }` | network mirror protocol; verify SHA256SUMS + GPG |
| npm | `registry=` in .npmrc | npm registry metadata JSON + tarballs |
| Docker / OCI images | registry-mirrors / image rewrite | Docker Registry HTTP API v2 / OCI Distribution |
| Raw binaries | HTTPS URL / `yardlock fetch` | publisher checksum or signature |
Phase 2: Go modules (GOPROXY), Helm, Terraform modules. Phase 3: PyPI, Composer, Maven.

## Behaviour that matters
- Metadata endpoints are rewritten per feed so clients only see approved versions.
- Blobs are content-addressed in S3 under `quarantine/` and `approved/`.
- First fetch pins the digest; different upstream bytes for the same version are never served and raise an alert.
- Unapproved version -> the format's native not-found error plus `X-Yardlock-Request-URL` header.
- Audit log is append-only and hash-chained. Requester cannot approve own request.

## Architecture
Stateless Go gateway (format adapters, metadata filter + policy engine, web UI + REST API), PostgreSQL
(catalog, requests, audit, River job queue), S3 blob store, isolated scan workers, policy rules from Git.
