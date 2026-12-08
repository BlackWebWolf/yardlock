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

Write migrations expand-then-contract so the previous gateway works against the new schema during the rollout. Roll back by redeploying the old image only if no contracting migration ran.

## Worker

The scan worker is a separate Deployment (`worker.args`, default `["worker", "--role=scan"]`) consuming the River `scan` queue; the jobs worker (`jobs.args`, `["worker", "--role=jobs"]`, gateway image) runs periodic jobs, blob promotion and notification delivery. Upgrade the scanner image together with the gateway so the verdict format and signing key stay compatible.

## Checks

`yardlock version`, `/readyz` green, `yardlock audit verify` prints `audit chain ok`, and a test `terraform init` or `npm view` against `sandbox` works.
