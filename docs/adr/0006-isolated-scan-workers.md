# ADR 0006: Scan workers isolated from gateway credentials

Status: accepted

## Context
Scanners unpack hostile artifacts (npm tarballs, images) and run third-party tools (Trivy, OSV).
A scanner exploit must not yield the ability to approve versions or write approved blobs.

## Decision
Scan workers run as a separate deployment of the same binary (`yardlock worker --role=scan`) with:
read-only access to `quarantine/` in S3; a DB role that can only consume scan jobs and insert
`scan_runs`/`findings`; no upstream credentials, no OIDC/API signing keys, no access to `approved/`.
Scanners see a version only through `core.Artifact`. Policy evaluation and promotion run in the
gateway/worker role, never in the scan role. Network egress is limited to vulnerability DB mirrors.

## Consequences
- Needs a second DB role and IAM policy; the Helm chart must ship both.
- A scanner failure yields `VerdictError`, which policy treats as not-pass (fail closed).
- Scan results are data, re-evaluated by policy; a compromised scanner can at worst forge a pass,
  which review and other scanners mitigate.
