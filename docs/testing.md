# Testing a Kubernetes install

For contributors and for checking a chart change end to end. To install Yardlock for your team, follow
[deploy/kubernetes.md](deploy/kubernetes.md) instead.

## End-to-end suite

`make e2e-remote` runs the full suite against a **test install** on any cluster: sign-in, users and groups,
personal API tokens (create, use, revoke, admin revoke, audit), request → fetch → scan → approve → promote for
npm, Terraform and OCI, rejection, the staging release-age hold that a person cannot waive, revocation, EOL
images, real `npm`/`terraform`/`crane` clients in a Job, audit anchoring, and the Playwright UI specs. It
changes the install's data (approvals, one permanent revocation per run), so never point it at a real install.

The release-age check reads publish times from the npm registry (`E2E_NPM_REGISTRY`, default
`https://registry.npmjs.org`) and requests the newest `electron-to-chromium` version inside staging's
`min_release_age`; it skips when staging has no gate or no such version may still be requested.

The test install needs `environment: test` and `testIdentityProvider.enabled: true` (the chart refuses the
test IdP otherwise), the test IdP as the default provider (`config.oidc.issuer: <publicUrl>/idp`,
`clientId: yardlock-test`), an `e2e-strict` provider, the feeds `sandbox` → `staging` → `prod`, and
`secrets.apiTokens`/`authProviders` set; `deploy/helm/yardlock/ci/test-install-values.yaml` is a complete
example on top of the EKS example. Generate the test users before `helm install` (the test IdP and the
gateway read the Secrets at start; after a later run, `kubectl -n yardlock rollout restart deploy`):

```sh
kubectl apply -f test/e2e-remote/namespace.yaml                  # namespace yardlock-e2e for the client Job
test/e2e-remote/test-users.sh https://yardlock-test.example.com    # test users + Secrets, see the script header
helm install yardlock deploy/helm/yardlock -n yardlock --timeout 15m -f values-eks.yaml -f values-test.yaml
make e2e-remote YARDLOCK_E2E_URL=https://yardlock-test.example.com KUBECONFIG=$HOME/.kube/yardlock-test
```

| Input | Default | Meaning |
|---|---|---|
| `YARDLOCK_E2E_URL` | (required) | public URL of the test install; also used by the client Job from inside the cluster |
| `KUBECONFIG` | kubectl default | reads the test users Secret, creates the client Job, triggers an audit-anchor run |
| `YARDLOCK_E2E_USERS_SECRET` | `yardlock-test-users` | Secret with keys `passwords` and `tokens.env` (written by `test-users.sh`) |
| `YARDLOCK_E2E_NAMESPACE` / `YARDLOCK_E2E_RELEASE` | `yardlock` / `yardlock` | where the install runs |
| `YARDLOCK_E2E_CLIENTS_NAMESPACE` | `yardlock-e2e` | namespace of the client Job |
| `YARDLOCK_E2E_CA` | none | CA file when the URL's certificate is private; the laptop and the client Job trust it |
| `YARDLOCK_E2E_UI=0` | UI on | skip the Playwright specs |

The kubeconfig needs: `get` on Secrets in the install namespace, `create` Jobs there (from the audit-anchor
CronJob), and create/delete of ConfigMaps, Secrets and Jobs plus `get` of pod logs in the clients namespace.
The client Job (`test/e2e-remote/clients-job.yaml`, images pinned by digest) runs as non-root under the
`restricted` Pod Security level; its NetworkPolicy allows DNS and HTTPS except link-local (no node metadata).
The client pods must resolve and reach `YARDLOCK_E2E_URL`; for an internal load balancer that is usually the
case already.

Results land in `deploy/e2e/results/` (gitignored): `suite.junit.xml`, `ui.junit.xml`, `suite.md`,
`summary.md`, and `state.json` with the versions the suite approved, the personal tokens it created and the
held requests it filed. Re-runs reuse approved versions. Revocation is permanent (ADR 0004) and there is no
delete API, so cleanup is revoke-only: `make e2e-remote-cleanup YARDLOCK_E2E_URL=...` rejects the open steps of
held requests, revokes leftover tokens (so reruns stay under the per-user token limit) and revokes the approved
versions; the next run moves to the next candidate versions in `deploy/e2e/suite.mjs`.

Without a cluster, `make e2e-local-up` / `make e2e-local` / `make e2e-local-down` run the same suite against
a second local compose stack ([runbooks/local.md](runbooks/local.md)).

## Chart checks

`make helm-lint helm-template` lints and renders the chart with the default values and every file in
`deploy/helm/yardlock/ci/` and `deploy/helm/yardlock/examples/`. It also checks that the chart refuses the test IdP
outside a test install, and refuses the default values, which name no vulnerability-DB source.
