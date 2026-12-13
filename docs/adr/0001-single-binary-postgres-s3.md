# ADR 0001: Single binary, PostgreSQL and S3

Status: accepted

## Context
Yardlock must be easy to self-host by small platform teams and still scale horizontally. Paid competitors
ship heavyweight appliances. We need durable metadata, a job queue and large blob storage.

## Decision
One Go binary `cmd/yardlock` with subcommands/roles (gateway, worker, migrate). All state lives in
PostgreSQL 16 (catalog, requests, audit, River job queue) and an S3-compatible object store (blobs).
The gateway is stateless; any number of replicas can run behind a load balancer.

## Consequences
- Two dependencies to operate; any S3-compatible store (SeaweedFS, Ceph RGW, Garage) covers on-prem and local dev. Not MinIO: its community edition was archived in 2026.
- River keeps jobs transactional with catalog changes (no separate broker).
- Postgres is the single point of truth and must be backed up; S3 blobs can be refetched except where
  upstream deleted them, so the bucket needs versioning or backup too.
- Scan workers run the same binary in a different role and deployment (see ADR 0006).
