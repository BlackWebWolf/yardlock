# Shadow mode

A feed in `mode: shadow` serves versions that are not approved, so a team can adopt Yardlock without breaking builds, and records what enforce mode would have refused. Switch the feed to `mode: enforce` when the report is empty or every entry has been requested.

## What shadow does

- An unapproved version is fetched from upstream on the first request through the normal pinning path: signatures and checksums are verified (npm registry signature and sha512, Terraform GPG-signed SHA256SUMS, raw publisher checksum/signature, OCI digests), the digest is pinned in the catalog and a later different digest is refused. The version stays in quarantine and is never approved by being served.
- The response is served from the quarantine zone. Rejected and revoked versions are still refused.
- Every such request is recorded as a blocked fetch with `would_block = true`, with the principal and, for CI callers, the GitLab project and pipeline.
- Metadata (npm packument, Terraform index) lists every upstream version in shadow mode.
- The approved-version monitor never revokes in a shadow feed: when `monitor.revoke_at` is met it sends
  `version.vulnerable` with action `would_revoke` and audits it; a revocation scheduled before the switch to shadow is
  cancelled (`monitor.revoke_cancelled`).
- Shadow needs an upstream for the format: the default public registries, or the ones you configured (raw files
  need their artifacts declared).

## Which feed to shadow

`staging` and `prod` are protected feeds by default (pipelines need a protected Git ref there), and protected feeds
refuse to run in shadow, because shadow serves unapproved bytes. So shadow is for discovery, not for prod itself:

1. Run `sandbox` in shadow and point existing builds at it, including the ones that will later use `prod`.
2. After a release cycle, the report lists everything those builds use. Request it with `--target prod` (or
   `yardlock seed`), so each version goes through `sandbox`, `staging` and `prod` with each feed's policy.
3. Switch each repository to the feed it belongs to once `yardlock diff <lockfile> --feed prod` shows nothing
   missing, then switch `sandbox` to enforce.

## Configuration

The mode is set per feed as `mode: shadow|enforce` in the feeds file (`YARDLOCK_FEEDS_FILE`, Helm `config.feeds`) and
stored with the feed, so it changes without a restart:

```
yardlock feeds apply --file feeds.yaml --dry-run   # prints e.g. "update sandbox: mode unset -> shadow"
yardlock feeds apply --file feeds.yaml
```

Every gateway replica picks the new mode up within `YARDLOCK_FEED_WATCH_INTERVAL` (default 5s) and logs
`feed mode changed`. The change is audited as `feed.update` with `before`/`after` `mode` and the actor.

Precedence, per feed:

1. `mode` stored from a feeds file, by `yardlock feeds apply` or by the gateway applying its own `YARDLOCK_FEEDS_FILE`
   at start;
2. otherwise `YARDLOCK_FEED_MODES` (Helm `config.feedModes`), e.g. `sandbox=shadow,staging=enforce`;
3. otherwise enforce.

A feed without `mode:` in the applied file is stored as `unset` and falls back to 2. The file stays the declarative
source: a gateway re-applies its own file when it starts, so keep the mounted file (the chart's ConfigMap) in step with
what you apply, or a restart reverts the mode. Feeds in the database that the gateway's file does not list are kept
(logged as a warning), so a feed added with `feeds apply` no longer stops a gateway; only `feeds apply --prune`
removes feeds.

- When `YARDLOCK_FEED_MODES` and the gateway's feeds file both set a mode they must agree, or the process refuses to start.
- Feeds not listed enforce. An unknown mode, a duplicate entry or a feed that does not exist is a startup error.
- The feeds in `YARDLOCK_REQUIRE_PROTECTED_REF_FEEDS` (default `staging,prod`; chart `config.requireProtectedRefFeeds`) must not run in shadow: the process refuses to start, `feeds apply` refuses the file, and a running gateway keeps such a feed in enforce and logs an error. `YARDLOCK_ALLOW_SHADOW_PROTECTED=true` (Helm: `config.allowShadowProtected`) overrides this knowingly; shadow on a protected feed serves unapproved bytes to production builds. `require_protected_ref` itself is still read at start only.
- The mode is read per request from the feed in the URL (for OCI, the first element of the image name, or
  `YARDLOCK_OCI_DEFAULT_FEED` for registry-mirror names).

## Rollout

1. Start the feed in shadow: set `mode: shadow` on it in the feeds file and `yardlock feeds apply` it (no restart), or set `feedModes: {sandbox: shadow}` and roll the gateway. Point clients at the feed as usual, see `docs/clients/`.
2. Let normal builds run for a full release cycle (a week is a good floor).
3. Read the report:

   ```
   yardlock shadow-report --feed sandbox --since 168h --format md
   ```

   `--format json` is for scripts; omit `--feed` for all feeds. The command reads the database with
   `YARDLOCK_DATABASE_DSN_GATEWAY` (or `YARDLOCK_DATABASE_DSN`), so on Kubernetes run it in a gateway pod, which has
   that variable set (the deployment is `<release>-gateway`, e.g. `yardlock-gateway`):

   ```
   kubectl -n yardlock exec deploy/yardlock-gateway -- yardlock shadow-report --feed sandbox --since 168h --format md
   ```

   `yardlock feeds apply` works the same way. The report lists, per feed, each package and version, how often it was
   fetched, first and last seen, and the CI projects and pipelines that fetched it.
4. File requests for every entry that should keep working (`yardlock request`, or `yardlock seed` for a bulk plan) and approve them. Rejected and revoked versions were refused all along; entries for them need a code change, not an approval.
5. Switch to enforce when a fresh report over the last cycle is empty: set `mode: enforce` in the feeds file and apply it (or remove the feed from `feedModes` and roll the gateway). Afterwards check that clients now get the request link instead of failures you did not expect (blocked-fetch stats of the feed).

Rollback is the reverse of step 5; shadow never approves anything, so nothing needs cleaning up.
