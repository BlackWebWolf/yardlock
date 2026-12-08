# ADR 0003: Per-feed metadata filtering instead of download blocking

Status: accepted

## Context
If metadata lists all upstream versions and only downloads are blocked, resolvers (npm, Terraform)
pick the newest version, fail, and builds break with confusing errors. Lockfiles also drift to
versions nobody approved.

## Decision
Each format adapter rewrites metadata per feed (`FormatAdapter.FilterMetadata`) so clients only see
versions with an active `feed_versions` row. Downloads are still checked (`Catalog.IsServable`) as
defence in depth. A request for an unapproved version gets the format's native not-found response
plus `X-Yardlock-Request-URL`.

## Consequences
- Resolvers naturally choose the newest approved version; ranges keep working.
- Metadata is feed-specific and cannot be shared across feeds in caches; cache key includes feed and
  approval-set version.
- Adapters must handle format-specific metadata (npm dist-tags pointing at hidden versions, OCI tag
  lists, Terraform version lists) correctly; each needs golden tests.
