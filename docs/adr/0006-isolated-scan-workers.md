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
The mapping is enforced as policy invariants over every rule (no rule can auto-approve `warn` or keep
a `fail` in review) and again by the pipeline's auto-approve guard (security review F10, 2026-12-09).
No verdict at all is not a review either: a person's approval of a version no check reported on is refused
unless they set an explicit, audited override (2026-12-13).

## Consequences
- Needs a second DB role and IAM policy; the Helm chart must ship both.
- A scanner failure yields `VerdictError`, which policy treats as not-pass (fail closed).
- Scan results are data, re-evaluated by policy; a compromised scanner can at worst forge a pass,
  which review and other scanners mitigate. Signatures stop a DB writer without the scan key from
  forging one, and make each pass attributable to a key.
- The signing form is part of the contract: changing it breaks verification of stored verdicts;
  a new form needs a new `type`.
- Key rotation: the gateway accepts a set of public keys; old rows stay verifiable while their key is listed.

## Addendum (B1, security review 2026-12 F04): the scan DB role

`yardlock migrate` creates the scan role (`YARDLOCK_DATABASE_ROLE_SCAN`, default `yardlock_scan`)
with exactly:

- `SELECT` on `packages`, `versions`, `version_files`, `version_provenance`, `terraform_signing_keys`;
- `INSERT` on `scan_runs` (every column except `id` and `notified_at`, plus `SELECT (id)` for
  `RETURNING`) and on `findings`;
- `SELECT, INSERT, UPDATE` on `river_job` and `river_queue`, limited by row-level security to
  the scan lanes `scan` and `scan_large` (gateway and jobs get permissive policies; the owner bypasses RLS);
- nothing on `requests`, `request_comments`, `decisions`, `feed_versions`, `audit_events` or any
  other table, and no `CREATE` on the schema.

`yardlock worker --role=scan` connects with `YARDLOCK_DATABASE_DSN_SCAN` and refuses to start if its
role can write `feed_versions`, `decisions` or `audit_events`, update `versions` or read `requests`
(`YARDLOCK_SCAN_ALLOW_PRIVILEGED_DB=true` overrides this for development only). It builds only a
`catalog.ScanStore` (version, file and provenance reads, `SaveScan`), the blob store and a River
client for the `scan` queue with leader election disabled (River maintenance needs the whole table;
the jobs worker leads). It no longer builds the catalog, queue or notifier: the jobs worker sends
scan-failure notifications by polling `scan_runs` for unnotified `error`/`fail` runs and stamping
`notified_at` (migration 0007). The Helm chart refuses to render when the scan DSN Secret is shared
with another role. A compromised scanner can at most insert verdicts (which policy distrusts unless
signed by a trusted key) and work or stall scan jobs.

Evaluation is triggered the same way: the jobs worker polls `scan_runs` for runs without `evaluation_enqueued_at` (migration 0008) and enqueues `evaluate` for their pending items in the claiming transaction; the scan worker only stores verdicts.

## Addendum (security review 2026-12 F16): the checks cannot read the key

The scanner CLIs run in the worker's container under its uid, so a mounted key file would be readable
by any of them. The key is passed as `YARDLOCK_SCAN_KEY` (env var), every `yardlock` process marks
itself non-dumpable at start (`PR_SET_DUMPABLE=0`, as ssh-agent does), and checks get a clean
environment. A compromised check therefore cannot read the key from a file, from the worker's
`/proc/<pid>/environ` or memory, or from its own environment. It can still influence verdicts the
worker signs while it runs (its own output, files of concurrent scans); see the review for the
residual risk.
