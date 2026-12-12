# Shadow mode

A feed in `mode: shadow` serves versions that are not approved, so a team can adopt Yardlock without breaking builds, and records what enforce mode would have refused. Switch the feed to `mode: enforce` when the report is empty or every entry has been requested.

## What shadow does

- An unapproved version is fetched from upstream on the first request through the normal pinning path: signatures and checksums are verified (npm registry signature and sha512, Terraform GPG-signed SHA256SUMS, raw publisher checksum/signature, OCI digests), the digest is pinned in the catalog and a later different digest is refused. The version stays in quarantine and is never approved by being served.
- The response is served from the quarantine zone. Rejected and revoked versions are still refused.
- Every such request is recorded as a blocked fetch with `would_block = true`, with the principal and, for CI callers, the GitLab project and pipeline.
- Metadata (npm packument, Terraform index) lists every upstream version in shadow mode.
- Shadow needs an upstream configured for the format (OCI: `WithUpstream`; Terraform: `Config.Upstream`; raw: configured artifacts and fetcher).

## Configuration

`YARDLOCK_FEED_MODES` sets the mode per feed (Helm: `config.feedModes`):

```
YARDLOCK_FEED_MODES=sandbox=shadow,staging=enforce,prod=enforce
```

- With `YARDLOCK_FEEDS_FILE` (Helm: `config.feeds`) the mode can be set per feed as `mode: shadow|enforce` instead; when both are set they must agree, or the process refuses to start.
- Feeds not listed enforce. An unknown mode, a duplicate entry or a feed that does not exist is a startup error.
- The feeds in `YARDLOCK_REQUIRE_PROTECTED_REF_FEEDS` (default `staging,prod`; chart `config.requireProtectedRefFeeds`) must not run in shadow: the process refuses to start. `YARDLOCK_ALLOW_SHADOW_PROTECTED=true` (Helm: `config.allowShadowProtected`) overrides this knowingly; shadow on a protected feed serves unapproved bytes to production builds.
- All adapters receive the public URL (`YARDLOCK_PUBLIC_URL`), so enforce-mode refusals carry the request link in `X-Yardlock-Request-URL`.
- Each format adapter has one mode, so when any feed is in shadow the gateway builds a second, shadow-mode instance of each adapter and routes by the `{feed}` path segment (OCI: the first element of the repository name, or `YARDLOCK_OCI_DEFAULT_FEED` for registry-mirror names). The shadow instances' pinning and upstream metrics are not exported.

## Rollout

1. Start the feed in shadow: set `feedModes: {sandbox: shadow}` (or add the feed to `YARDLOCK_FEED_MODES`) and roll the gateway. Point clients at the feed as usual, see `docs/clients/`.
2. Let normal builds run for a full release cycle (a week is a good floor).
3. Read the report:

   ```
   yardlock shadow-report --feed sandbox --since 168h --format md
   ```

   `--format json` is for scripts; omit `--feed` for all feeds. The command reads the database with `YARDLOCK_DATABASE_DSN_GATEWAY` (or `YARDLOCK_DATABASE_DSN`).
4. File requests for every entry that should keep working (`yardlock request`, or `yardlock seed` for a bulk plan) and approve them. Rejected and revoked versions were refused all along; entries for them need a code change, not an approval.
5. Switch to enforce when a fresh report over the last cycle is empty: remove the feed from `feedModes` (or set it to `enforce`) and roll the gateway. Afterwards check that clients now get the request link instead of failures you did not expect (blocked-fetch stats of the feed).

Rollback is the reverse of step 5; shadow never approves anything, so nothing needs cleaning up.

## Report

`shadowreport.Build` reads the would-block records and renders Markdown or JSON per feed: package, version, request count, first/last seen, CI projects and pipelines. Use it to decide what to request before enforcing.

## Adapter options

| Adapter | Option |
|---|---|
| npm, raw, terraform | `Config.Mode` (`blocked.Enforce` / `blocked.Shadow`) |
| OCI | `oci.WithMode(mode)`, `oci.WithBaseURL(publicURL)` |

`blocked.ParseMode` parses the mode string. The default is enforce.
