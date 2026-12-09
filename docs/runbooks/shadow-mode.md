# Shadow mode

A feed in `mode: shadow` serves versions that are not approved, so a team can adopt Yardlock without breaking builds, and records what enforce mode would have refused. Switch the feed to `mode: enforce` when the report is empty or every entry has been requested.

## What shadow does

- An unapproved version is fetched from upstream on the first request through the normal pinning path: signatures and checksums are verified (npm registry signature and sha512, Terraform GPG-signed SHA256SUMS, raw publisher checksum/signature, OCI digests), the digest is pinned in the catalog and a later different digest is refused. The version stays in quarantine and is never approved by being served.
- The response is served from the quarantine zone. Rejected and revoked versions are still refused.
- Every such request is recorded as a blocked fetch with `would_block = true`, with the principal and, for CI callers, the GitLab project and pipeline.
- Metadata (npm packument, Terraform index) lists every upstream version in shadow mode.
- Shadow needs an upstream configured for the format (OCI: `WithUpstream`; Terraform: `Config.Upstream`; raw: configured artifacts and fetcher).

## Report

`shadowreport.Build` reads the would-block records and renders Markdown or JSON per feed: package, version, request count, first/last seen, CI projects and pipelines. Use it to decide what to request before enforcing.

## Adapter options

| Adapter | Option |
|---|---|
| npm, raw, terraform | `Config.Mode` (`blocked.Enforce` / `blocked.Shadow`) |
| OCI | `oci.WithMode(mode)`, `oci.WithBaseURL(publicURL)` |

`blocked.ParseMode` parses the `mode: enforce|shadow` string of the feed configuration. The default is enforce.
