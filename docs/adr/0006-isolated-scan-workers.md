# ADR 0006: Scan workers isolated from gateway credentials

Status: accepted (amended T01c: signed verdicts, status mapping)

## Context
Scanners unpack hostile artifacts (npm tarballs, images) and run third-party tools (Trivy, OSV).
A scanner exploit must not yield the ability to approve versions or write approved blobs.

## Decision
Scan workers run as a separate deployment of the same binary (`yardlock worker --role=scan`) with:
read-only access to `quarantine/` in S3; a DB role that can only consume scan jobs and insert
`scan_runs`/`findings`; no upstream credentials, no OIDC/API signing keys, no access to `approved/`.
Scanners see a version only through `core.Artifact`. Policy evaluation and promotion run in the
gateway/worker role, never in the scan role. Network egress is limited to vulnerability DB mirrors.

### Signed verdicts
Each scan worker holds an Ed25519 key (`--scan-key`, hex seed) whose public half the gateway
trusts by `key_id = "ed25519:" + hex(SHA-256(pub)[:8])`. The worker signs every
`core.ScanVerdict` before storing it; the signature is stored with the run
(`scan_runs.digest, key_id, signed_at, signature`, migration 0002). The signed bytes are the
RFC 8785 JCS (same implementation as the audit log, ADR 0005) of

    {type: "yardlock.scan_verdict.v1", version_id, digest, scanner, status, summary,
     findings: [{id, severity, title, description, location, fixed_in, url}, ...],
     started_at, finished_at, key_id, signed_at}

with severity as its name, times as RFC 3339 UTC (`time.RFC3339Nano`) truncated to microseconds
before signing so a Postgres round trip still verifies, and findings in scanner order (storage
must return them in insert order). `type` separates these signatures from other signed objects;
`version_id` + `digest` bind the verdict to one pinned artifact, so it cannot be replayed onto
another version. The gateway verifies before policy uses a verdict (`scan.VerifyVerdict`).

### Status mapping
| Verdict | Policy (T20) |
|---|---|
| `fail` | `reject` |
| `warn` | `needs_review` |
| `error` | `needs_review` (fail closed: never auto-approved) |
| `pass` | eligible; other rules (release age, licence, ...) still decide |

An unsigned verdict, a bad signature, an unknown `key_id`, or a digest different from the
version's pinned digest is treated as `error`. The worst status across scanners wins.

## Consequences
- Needs a second DB role and IAM policy; the Helm chart must ship both.
- A scanner failure yields `VerdictError`, which policy treats as not-pass (fail closed).
- Scan results are data, re-evaluated by policy; a compromised scanner can at worst forge a pass,
  which review and other scanners mitigate. Signatures stop a DB writer without the scan key from
  forging one, and make each pass attributable to a key.
- The signing form is part of the contract: changing it breaks verification of stored verdicts;
  a new form needs a new `type`.
- Key rotation: the gateway accepts a set of public keys; old rows stay verifiable while their key is listed.
