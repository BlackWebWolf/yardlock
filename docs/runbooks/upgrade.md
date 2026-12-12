# Upgrade

## Helm

```sh
helm upgrade yardlock deploy/helm/yardlock -n yardlock -f values.yaml \
  --set image.gateway.digest=sha256:<new> --set image.scanner.digest=sha256:<new>
```

Prefer digests; they win over tags. The chart `appVersion` is the default tag. The gateway has a PodDisruptionBudget (`gateway.pdb`), readiness on `/readyz`, liveness on `/healthz`, and metrics on `YARDLOCK_METRICS_ADDR` (default `:9090`).

## Migrations

The chart runs a Job as a `pre-install,pre-upgrade` hook (weight -5, `backoffLimit: 1`, deadline 600 s) with `migrations.command`. If it fails, Helm aborts the upgrade and the old pods keep running. Read the Job log, fix, and rerun `helm upgrade`.

`yardlock migrate` applies the embedded SQL in `migrations/` and the River queue migrations; it is idempotent and runs as the pre-install/pre-upgrade hook (`migrations.args`, default `["migrate"]`).

### Database roles (security review 2026-12, F04/F14)

Each component connects as its own PostgreSQL role: migrate as the schema owner (`secrets.migrateDatabaseDsn` -> `YARDLOCK_DATABASE_DSN_MIGRATE`), the gateway as `yardlock_gateway` (`secrets.databaseDsn` -> `..._GATEWAY`), the jobs worker as `yardlock_jobs` (`secrets.jobsDatabaseDsn` -> `..._JOBS`), the scan worker as `yardlock_scan` (`secrets.scanDatabaseDsn` -> `..._SCAN`) and the audit-anchor CronJob as `yardlock_audit` (`secrets.auditDatabaseDsn` -> `..._AUDIT`). Role names are `config.database.roles` (`YARDLOCK_DATABASE_ROLE_*`); pick distinct names per database when installs share a cluster, roles are cluster-wide. Every variable also has a `_FILE` form; without a role-specific DSN a process falls back to `YARDLOCK_DATABASE_DSN` (single-role dev installs; the gateway then logs a warning that it owns the audit log, and the scan worker refuses to start unless `YARDLOCK_SCAN_ALLOW_PRIVILEGED_DB=true`).

After the migrations, `yardlock migrate` creates the roles if missing, sets each password from the matching role DSN (the DSN's user must equal the role name; the password is sent as a SCRAM verifier), revokes `CREATE` on the schema from `PUBLIC`, converges the grants and enables row-level security on `river_job`/`river_queue`. It needs `CREATEROLE` and fails closed on unsafe roles (see ADR 0005/0006 addenda). With `config.database.manageRoles: false` (`YARDLOCK_DATABASE_MANAGE_ROLES=false`) it does none of this: run the output of `yardlock migrate --print-roles` as the owner after every upgrade instead. The chart refuses to render if two roles share a Secret key.

Moving an existing single-DSN install:

1. The current DSN's user owns the tables: keep it as the owner. Create `yardlock-db-owner` with that DSN.
2. Create `yardlock-db` (now the gateway role), `yardlock-jobs-db`, `yardlock-scan-db`, `yardlock-audit-db` with DSNs for the new role names and fresh passwords (`openssl rand -base64 24`, URL-encoded). The roles need not exist yet.
3. Create `yardlock-audit-anchor-key` (`key` = hex Ed25519 seed, e.g. `openssl genpkey -algorithm ed25519 -outform DER | tail -c 32 | xxd -p -c 64`), and set `config.auditAnchor.trustedKeys` to its public key. Prepare the anchor bucket (Object Lock, see ADR 0005 addendum) and the anchor service account's IAM role; deny the gateway, jobs and scan IAM roles `audit-anchors/*`.
4. `helm upgrade`: the migrate hook creates the roles before the new pods start. If it fails with `unsafe database role`, fix the named role (e.g. `REASSIGN OWNED`, revoke a membership) and rerun.
5. Check: gateway and jobs logs have no `owns audit_events` warning, the scan worker is ready, `yardlock audit anchor` ran once (`kubectl create job --from=cronjob/<release>-audit-anchor anchor-now`) and `yardlock audit verify --anchors` passes.

River's daily reindexer needs index ownership, so under the jobs role it logs a permission error once a day; reindex as the owner during maintenance if the River indexes bloat.

### Request chains (migration 0021)

Migration 0021 adds `requests.target_feed` (with a check that it is the last feed of `requests.feeds`) and
`request_items.feed`, and replaces the unique key on `(request_id, version_id)` with `(request_id, version_id, feed)`.
Existing rows keep NULL in both columns and keep their meaning, so open requests finish as before. The previous
gateway can still read and decide old requests during the rollout, but it would decide a new chain request's item in
every chain feed at once, and an old jobs worker fails renewal requests (its `ON CONFLICT` names the dropped key): roll
the gateway and the jobs worker together and avoid deciding requests on old pods.
Before the upgrade:

1. Give every feed of each chain (`sandbox`, `staging`, `prod`) approver groups: requests for prod now wait for each
   feed in turn unless its policy auto-approves.
2. Drop approver groups from `YARDLOCK_CI_JWT_GROUPS`; pipelines no longer promote or approve. Move CI promotion
   jobs to approvers (`yardlock promote`) or `promotion_mode: auto`.
3. Pipelines on unprotected refs that request into staging or prod now get 403 `protected_ref_required`; have them
   request `--target sandbox` or run on protected refs.
4. Scripts that request `--feed sandbox` (or `feeds: ["sandbox"]`) for sandbox only must add `--target sandbox`
   (`target: "sandbox"`); without it the request continues to prod.

Write migrations expand-then-contract so the previous gateway works against the new schema during the rollout. Roll back by redeploying the old image only if no contracting migration ran.

## Worker

The scan worker is a separate Deployment (`worker.args`, default `["worker", "--role=scan"]`) consuming the River `scan` queue; the jobs worker (`jobs.args`, `["worker", "--role=jobs"]`, gateway image) runs periodic jobs, blob promotion and notification delivery. Upgrade the scanner image together with the gateway so the verdict format and signing key stay compatible.

## Policy

The policy needs a `required_scanners.<format>` entry for every enabled format (`YARDLOCK_FORMATS`, chart
`config.formats`); the gateway and jobs refuse to load a policy without one (F11, fail closed) and name the format and
the line to add. New formats are never enabled by default, so a policy made from an older
`examples/policy/standard.yaml` keeps working after an upgrade. Entries for formats that are not enabled are
allowed, and a version of a format without an entry never auto-approves.

To enable `go`, `terraform-module` or `helm`:

1. Add the entry to the policy ConfigMap and let it reload:

   ```yaml
   required_scanners:
     go: [integrity, vulnerability]
     terraform-module: [integrity]
     helm: [integrity, misconfiguration]   # needs trivy-config in config.scan.scanners; or helm: [integrity]
   ```

2. Add the formats to `config.formats` (e.g. `[terraform, npm, oci, raw, go, terraform-module, helm]`) and
   `helm upgrade`. For `helm`, also set `config.helm.repositories` for classic chart repositories. For
   `terraform-module` with more than one gateway replica, first create the Secret `yardlock-terraform-module`
   (`url-key`: `openssl rand -base64 32`); without it each pod signs archive URLs with its own key and logs a warning.
3. Allow egress to the new upstreams in `networkPolicy.upstreamRegistryCIDRs` (Go proxy and checksum database, module
   archive hosts such as `codeload.github.com`, chart repositories).

## Checks

`yardlock version`, `/readyz` green, `yardlock audit verify --anchors` prints `audit chain ok: ...`, and a test `terraform init` or `npm view` against `sandbox` works.
