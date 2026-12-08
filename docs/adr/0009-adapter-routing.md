# ADR 0009: Adapter routing

Status: accepted

## Context
Every feed (ADR 0003) serves its own filtered view of each format, so the feed must be part of
every client URL. Clients are configured with one base URL per registry and cannot send the feed
any other way (no custom headers in npm, Terraform or Docker). The terraform, npm and raw adapters
already route on a feed path prefix; OCI cannot, because Docker and containerd always request
`/v2/...` at the registry host root.

`FormatAdapter.FilterMetadata` does not receive the feed: npm reads it from the context
(`npm.WithFeed`) because its rewritten tarball URLs are feed-specific. A hidden context value is
easy to forget and fails only at runtime.

## Decision
- Every format except OCI is mounted under the per-feed prefix `/{feed}/{format}/...`:
  `/{feed}/terraform/...`, `/{feed}/npm/...`, `/{feed}/raw/...`. Adapters read the feed from the
  path and register their own patterns below that prefix.
- OCI is the exception: routes are `/v2/{feed}/{repository...}`, the feed being the first path
  element of the image name (`docker pull yardlock.example/prod/library/alpine`). `GET /v2/`
  answers 401 with `WWW-Authenticate: Bearer realm=<base>/v2/token` and the Docker token handshake
  runs at `/v2/token`. A name whose first element is not a known feed is `NAME_UNKNOWN`.
- `FilterMetadata` will receive the feed explicitly (the `core.Feed` or its name as a parameter),
  replacing `npm.WithFeed`. This is a breaking change to `core.FormatAdapter`, scheduled after the
  OCI upstream task (T25b) merges so the adapters are changed once.

## Consequences
- One feed is one base URL per format (`https://yardlock.example/prod/npm/`), so moving a project
  from staging to prod is a config change on the client.
- OCI clients address feeds through the image name, so `prod/` and `staging/` images of the same
  repository are different names to Docker and are cached separately on clients.
- Until the `FilterMetadata` change lands, callers of the npm adapter must set `npm.WithFeed`.
