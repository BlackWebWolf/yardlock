# Compliance: evidence, SBOM, usage and changes

This page is for people who answer to auditors and to incident response. It covers what Yardlock records about
every dependency version, and how to get it out:

| Question | Where the answer comes from |
|---|---|
| Who approved this version, when, on which evidence? | The version's request, scans and decisions; the audit log |
| What may be used in production right now? | The feed's SBOM (CycloneDX) |
| Where is this package used? Are we affected by a bad version? | The pull log: `yardlock where-used` |
| What changed in production since the last review? | The changes report: `yardlock changes` |
| Can we prove the history was not rewritten? | `yardlock audit verify` |
| Evidence for a period, in a spreadsheet | Audit page → Export as CSV |

All reports are read-only and available to every signed-in user, because they show the same data the package
pages already do. The audit log export needs an auditor or admin group.

## What is recorded for each version

- **Content:** the digest pinned on first fetch (for Terraform providers, one per platform file). Afterwards
  Yardlock serves only those bytes.
- **Request:** who asked, for which feeds and why. Requests come from people, CI jobs (with the GitLab project)
  and coding agents (with the token owner).
- **Checks:** each scan verdict is signed by the scan worker and bound to the digest, with its findings.
- **Decision:** the policy rule that approved or held it, or the person who approved or rejected it. The
  requester can never approve their own request.
- **Lifecycle:** promotions between feeds, the approval expiry, and revocation with its reason.
- **Pulls:** every download through a feed, with the identity that made it (see below), the feed and the time.

Every change above is also an event in the hash-chained audit log.

## SBOM of a feed

A feed is the list of versions that may be used in an environment. Its SBOM is a CycloneDX 1.6 JSON document
with one component per version that the feed serves now: approved there, not revoked, not expired.

```sh
yardlock sbom --feed prod > prod.cdx.json
```

In the web UI: **Reports → Download SBOM**. Over the API: `GET /api/v1/feeds/prod/sbom`.

Each component has:
- a package URL: `pkg:npm/...`, `pkg:golang/...` or `pkg:oci/<name>@sha256:...?repository_url=...`. Terraform,
  Helm and raw artifacts have no purl type of their own, so they use `pkg:generic/...?type=terraform` and similar;
- `hashes` with the pinned digest;
- `yardlock:*` properties with the evidence: `approved_at`, `approved_by` (the person, or `policy`),
  `decision`, `policy_reason`, `promoted_from`, `request` (link), `requested_by`, `request_reason`,
  `expires_at`, `upstream_published_at` and `last_pulled` from this feed. OCI components also list their
  tags, and Terraform providers list each platform file with its digest (`yardlock:file`).

The SBOM lists what is *allowed*. A build uses a subset of it: pair it with the SBOM of each application (from
your build tooling) when you need per-application detail.

## Where a package is used

Every pull through a feed is logged with the identity that made it:

| Client | Recorded as |
|---|---|
| GitLab CI with a job token | the project path, for example `payments/api` |
| CLI, Docker or npm with an API token | the token's owner |
| Node pulls with a network-scoped anonymous token (`YARDLOCK_OCI_ANONYMOUS_PULL_CIDRS`) | `anonymous:<cidr>`, for example `anonymous:10.20.0.0/19` |
| Anonymous image pulls (`YARDLOCK_OCI_ANONYMOUS_PULL`) | counted, without a name |

```sh
yardlock where-used npm lodash --range '<4.17.21' --since 180d
```
```
npm lodash <4.17.21: 2 clients since 2026-06-15

VERSION  FEED     CLIENT            PULLS  FIRST       LAST
4.17.20  prod     payments/api      112    2026-07-01  2026-12-11
4.17.20  staging  platform/web      9      2026-11-02  2026-12-10
```

Options: an exact version instead of `--range`, `--feed` for one feed, `--json` for scripts. In the web UI, the
package page has a **Used by** card for the last 90 days. Coding agents can ask the same question through the
MCP tool `where_used`.

`--range` takes a semver constraint, so it works for npm, Terraform, Helm, Go and versioned raw tools. Container
images are approved by digest: give the digest as the version.

The answer covers pulls through Yardlock only. A build that never pulled a version (because it had it cached,
for example) does not appear, so keep the window long enough to cover your slowest release cycle.

## Changes in a period

For periodic reviews: everything that was approved, promoted, rejected, revoked or expired in a feed.

```sh
yardlock changes --feed prod --since 90d               # table
yardlock changes --feed prod --since 2026-10-01 --until 2027-01-01 --format csv > q4-prod.csv
```

In the web UI: **Reports → Changes**, with a CSV download. Each row has the date, the change, the package and
version, who decided (a person, `policy` or `pipeline`), the reason, and the link to the request. Expiry has no
actor: it happens when an approval reaches its end date.

## The audit log

The audit log is the complete history, and the reports above are views of it. It is append-only and
hash-chained (RFC 8785 canonical JSON), and its head is anchored to S3 Object Lock.

```sh
yardlock audit verify                      # checks the whole chain
curl -H "Authorization: Bearer $TOKEN" https://yardlock.example.com/api/v1/audit/export > audit.ndjson
```

The export is JSON lines with each event's hash, so it can be verified offline.

For evidence packs and spreadsheets, export as CSV. In the web UI: **Audit**, choose a tab (all events,
break-glass, approvals, rejections, promotions, revocations) and a period, then **Export as CSV**. Over the API:

```sh
curl -H "Authorization: Bearer $TOKEN" \
  "https://yardlock.example.com/api/v1/audit/events?format=csv&type=decision.revoke&from=2026-10-01T00:00:00Z&to=2027-01-01T00:00:00Z" \
  > q4-revocations.csv
```

The CSV is oldest first with the columns `seq, at, actor, action, subject, data, prev_hash, hash`. It takes the
same filters as the Audit page (`type`, `actor`, `version_id`, `request_id`, `from`, `to`). Each row keeps its
hash and the previous event's hash, so an auditor can match any row to the verified chain. A filtered CSV is a
selection: prove completeness with `yardlock audit verify` or the full JSON export. Cells that a spreadsheet
would read as a formula are prefixed with `'`. Reading the audit log needs the
`auditor` or `admin` group (`YARDLOCK_AUDIT_GROUPS`).

## Retention

Pull log rows are not pruned automatically. If your policy limits how long access logs are kept, delete old
`pull_log` rows with a scheduled job; reports then cover the remaining period. Audit events are never deleted.
