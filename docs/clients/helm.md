# Helm charts

Yardlock serves Helm charts two ways. Both are the `helm` format: requests, policy (`required_scanners.helm`) and
blocked-pull records use `helm`, whichever way a chart is pulled.

| Upstream | Package name | Client |
|---|---|---|
| Classic chart repository (`index.yaml`) | `<alias>/<chart>`, e.g. `bitnami/redis` | `helm repo add` + `helm pull/install <alias>/<chart>` |
| OCI registry | `<registry>/<path>/<chart>`, e.g. `registry-1.docker.io/bitnamicharts/redis` | `helm pull/install oci://<host>/<feed>/<registry>/<path>/<chart>` |

Versions are chart versions (`19.6.4`). A chart's images are separate `oci` packages: approving a chart does not
approve the images it deploys (the `helm-images` check lists them).

The format is off by default. To enable it, add `helm: [integrity, misconfiguration]` under `required_scanners` in the
policy (with `trivy-config` in the scan worker's checks, or `helm: [integrity]`), then add `helm` to `YARDLOCK_FORMATS`
(chart: `config.formats`).

## Classic repositories

The operator maps an alias to each upstream repository URL (the URL that holds `index.yaml`) with
`YARDLOCK_HELM_REPOSITORIES` (chart: `config.helm.repositories`):

```sh
YARDLOCK_HELM_REPOSITORIES=bitnami=https://charts.bitnami.com/bitnami,jetstack=https://charts.jetstack.io
```

Clients add one repository per alias and feed:

```sh
helm repo add bitnami https://yardlock.example.com/prod/helm/bitnami --username token --password "$YARDLOCK_TOKEN"
helm pull bitnami/redis --version 19.6.4
```

`yardlock setup helm --feed prod --repo bitnami` prints these commands for your server (and the `helm registry login`
for OCI charts). On macOS Helm ignores `SSL_CERT_FILE`; `--ca <file>` prints the keychain command.

Helm sends repository credentials as Basic auth; Yardlock takes the password as the token and ignores the user
name. `YARDLOCK_TOKEN` is your personal API token ([getting a token](../cli.md#getting-a-token)).

Routes:

- `GET /<feed>/helm/<alias>/index.yaml`: the approved versions of the alias's charts in this feed, built from the
  pinned upstream index entries. Every entry carries the pinned digest and a chart URL relative to the repository,
  `charts/<chart>/<version>/<chart>-<version>.tgz`, so Helm downloads through Yardlock. Upstream is not contacted.
- `GET /<feed>/helm/<alias>/charts/<chart>/<version>/<chart>-<version>.tgz` and `...tgz.prov`: the pinned bytes.

An unapproved version is missing from `index.yaml`, so `helm pull` answers `chart "redis" version "19.6.4" not
found`. Run `yardlock why helm bitnami/redis 19.6.4`, or request it in the web UI. Fetching the archive URL directly
returns 404 as plain text (`not approved in this feed`, `request it at: <url>`, `X-Yardlock-Request-URL`) and is
recorded as a blocked pull.

A feed in shadow mode lists every upstream version in `index.yaml` (minus rejected and revoked ones), serves them,
and records each unapproved download; see [shadow mode](../runbooks/shadow-mode.md).

### Integrity and provenance

At fetch, the archive must match the `digest` of its upstream `index.yaml` entry; the entry is stored as
provenance (`helm_index_entry`) and the `integrity` check re-verifies it. An index entry without a digest is
accepted only when the chart has a `.prov` file, whose listed digest is then used, and the integrity check reports
the gap. When the `.prov` file and the index disagree, the fetch fails.

`YARDLOCK_HELM_KEYRING_FILE` (chart: `files.helmKeyring`, a ConfigMap with an armored or GnuPG binary public
keyring) is optional. When set, every chart that has a `.prov` file must carry a valid signature from a key in it,
otherwise the version is refused; the signer is stored as provenance (`helm_keyring`). Charts without `.prov` are
still accepted, so a keyring does not require every chart to be signed. Clients can verify again with
`helm pull --verify --keyring <pubring.gpg>`.

## OCI charts

OCI charts use the OCI registry routes and need the `oci` format enabled; upstream registries are those of the
oci adapter (`YARDLOCK_OCI_ENDPOINTS`, docs/clients/docker.md). Authenticate as for images:

```sh
helm registry login yardlock.example.com --username token --password "$YARDLOCK_TOKEN"
helm pull oci://yardlock.example.com/prod/registry-1.docker.io/bitnamicharts/redis --version 19.6.4
```

Yardlock recognises a chart by its config media type (`application/vnd.cncf.helm.config.v1+json`) and requires
exactly one chart layer plus an optional provenance layer; the version digest is the manifest digest. A `+` in a
chart version is a `_` in the tag, as Helm pushes it. Requesting a chart as an `oci` image is refused with a
pointer to `helm:<name>`. With a keyring configured, the provenance layer is verified like a `.prov` file.

Unapproved versions answer 404 on the manifest, with the request link in `X-Yardlock-Request-URL`, and are
recorded as blocked `helm` pulls.

## Checks

| Check | Kind | What it does |
|---|---|---|
| `integrity` | integrity | index digest (classic) or manifest walk and config media type (OCI); `.prov` signature when a keyring is stored |
| `trivy-config` | misconfiguration | `trivy config` on the chart with its default values; warns at high, which sends the chart to a human; never fails by default, since a fail is a reject no approver can override and operators need RBAC the checks rate critical (`YARDLOCK_TRIVY_CONFIG_FAIL_SEVERITY`, `YARDLOCK_TRIVY_CONFIG_WARN_SEVERITY`). Uses trivy's embedded checks, no database |
| `helm-images` | inventory | images referenced by default values and literal `image:` lines in templates (subcharts included), as info findings |

Image vulnerability and EOL checks do not apply to a chart; require them on the images (`oci`).

## Requests and lockfiles

`Chart.lock` is a supported lockfile (`yardlock request Chart.lock --feed prod --reason ...`, `yardlock seed --repo`, the web form upload). OCI
dependencies become `helm:<registry>/<path>/<chart>`; HTTP dependencies are named by repository URL and chart, and
the gateway maps the URL to its alias (unknown URLs are refused). `file://` and `@alias` repositories are skipped
with a warning.
