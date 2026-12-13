# CI pipelines (GitLab CI, GitHub Actions)

A pipeline authenticates to Yardlock with its own short-lived OIDC token: a GitLab job `id_token` or a GitHub Actions
OIDC token. Nothing secret is stored in CI settings, and Yardlock sees which project, ref and user ran the job. Two
copy-paste starting points live in the repository:

| File | What it is |
|---|---|
| [`examples/ci/gitlab/yardlock.gitlab-ci.yml`](../../examples/ci/gitlab/yardlock.gitlab-ci.yml) | GitLab CI template: hidden jobs to `extends` (npm, Terraform, Docker, the CLI, a lockfile check and a request job) |
| [`examples/ci/github/yardlock.yml`](../../examples/ci/github/yardlock.yml) | GitHub Actions workflow: install the CLI, check `package-lock.json` against the feed, `npm ci` from the feed |

## Server side

The server has to trust the CI's tokens; both are off until configured (all variables in
[configuration.md](../configuration.md#authentication-and-sessions)):

- GitLab: `YARDLOCK_CI_JWT_ISSUER` (your GitLab URL), `YARDLOCK_CI_JWT_AUDIENCE` (any string, e.g. `yardlock`) and
  `YARDLOCK_CI_JWT_NAMESPACES` (the groups or projects allowed to authenticate). Details in
  [terraform.md](terraform.md#gitlab-ci).
- GitHub: `YARDLOCK_GITHUB_OIDC_AUDIENCE` and `YARDLOCK_GITHUB_OIDC_REPOSITORIES`, plus
  `YARDLOCK_GITHUB_OIDC_PROTECTED_REFS` or `YARDLOCK_GITHUB_OIDC_PROTECTED_ENVIRONMENTS` for requests whose chain
  reaches a protected feed. Details in [terraform.md](terraform.md#github-actions).

CI only asks: a pipeline can install from a feed, `diff`, `why` and `request`; approving, rejecting and promoting
return 403. A request whose promotion chain reaches a feed with `require_protected_ref` (staging and prod by default)
must come from a protected ref; `--target sandbox` works from any branch.

## GitLab CI

Copy `yardlock.gitlab-ci.yml` into the repository (or a shared CI project) and include it:

```yaml
include:
  - local: ci/yardlock.gitlab-ci.yml

variables:
  YARDLOCK_HOST: yardlock.example.com   # server host name, no scheme or port
  YARDLOCK_FEED: prod
  YARDLOCK_AUDIENCE: yardlock           # = YARDLOCK_CI_JWT_AUDIENCE on the server

lockfile:
  extends: .yardlock-lockfile-check
  variables: {YARDLOCK_LOCKFILE: package-lock.json}
  rules:
    - changes: [package-lock.json]

request:
  extends: .yardlock-lockfile-request
  variables: {YARDLOCK_LOCKFILE: package-lock.json}
  rules:
    - if: $CI_COMMIT_REF_PROTECTED == "true"
      changes: [package-lock.json]
      when: manual
  allow_failure: true

build:
  image: node:24
  extends: .yardlock-npm
  script: npm ci

plan:
  image: {name: hashicorp/terraform:1.14, entrypoint: [""]}
  extends: .yardlock-terraform
  script: terraform init -lockfile=readonly

docker-build:
  image: docker:28
  services: [docker:28-dind]
  extends: .yardlock-docker
  script: docker build -t app .   # FROM ${YARDLOCK_HOST}/${YARDLOCK_FEED}/library/alpine:3 in the Dockerfile
```

Every job extends `.yardlock-auth`, which asks GitLab for an `id_token` named `YARDLOCK_TOKEN` with the audience
`YARDLOCK_AUDIENCE`. That is the variable the CLI reads, and the one the npm, Terraform and Docker setups use:

| Hidden job | What its `before_script` does |
|---|---|
| `.yardlock-npm` | writes an npmrc outside the checkout with `registry=https://<host>/<feed>/npm/` and `_authToken=${YARDLOCK_TOKEN}` (npm expands it) and exports `NPM_CONFIG_USERCONFIG`. A `registry=` in the repository's own `.npmrc` wins over it |
| `.yardlock-terraform` | writes a CLI config with `provider_installation { network_mirror { url = "https://<host>/<feed>/terraform/providers/" } direct { exclude = ["*/*"] } }`, exports `TF_CLI_CONFIG_FILE` and `TF_TOKEN_<host>` (dots become `_`, hyphens `__`) |
| `.yardlock-docker` | `docker login <host> --username token --password-stdin` with the token; images are `<host>/<feed>/<name>` |
| `.yardlock-cli` | downloads `yardlock_<version>_linux_<arch>.tar.gz` of `YARDLOCK_CLI_VERSION`, checks it against `SHA256SUMS` and installs `yardlock` |

A job with its own `before_script` replaces the template's; keep both with `!reference`:

```yaml
build:
  extends: .yardlock-npm
  before_script:
    - !reference [.yardlock-npm, before_script]
    - npm config list
```

**Lockfile check** (`.yardlock-lockfile-check`) runs `yardlock diff <lockfile> --feed <feed>` and, for each entry
that is missing or still pending (up to `YARDLOCK_WHY_LIMIT`, default 20), `yardlock why <format> <name> <version>
--feed <feed>`, which prints the state, the open request's link, or the `yardlock request pkg ...` command and the
request form URL (`https://<host>/requests/new?feed=...&format=...&package=...&version=...`). It ends with the
command that requests the whole lockfile, and fails, because an install from the feed would fail too. Output looks
like:

```
STATUS   FORMAT  PACKAGE      VERSION  DETAIL
missing  npm     @types/node  22.5.4   not in catalog
pending  npm     debug        2.6.9    requested
feed prod: 1 approved, 1 pending, 1 missing

Not installable from feed prod yet:

npm @types/node 22.5.4
Version: not in the catalog yet (never requested or fetched)

Feed prod: unknown
  Not approved in this feed, so the feed does not list it.
  Request it: yardlock request pkg npm @types/node 22.5.4 --target prod --reason TEXT
              (it is decided feed by feed along the promotion chain up to that feed)
  or open:    https://yardlock.example.com/requests/new?feed=prod&format=npm&package=%40types%2Fnode&version=22.5.4
...
To request everything in package-lock.json at once (from your machine, or the request job):
  yardlock request package-lock.json --feed prod --reason "..."
```

`YARDLOCK_LOCKFILE` takes anything `yardlock request` reads: `package-lock.json`, `npm-shrinkwrap.json`,
`.terraform.lock.hcl`, `go.sum`, `go.mod`, `Chart.lock`, `yardlock-tools.yaml`, a Dockerfile or a Kubernetes
manifest. Add one job per lockfile.

**Request job** (`.yardlock-lockfile-request`) runs `yardlock request <lockfile> --feed <feed> --reason <reason>
--wait=<YARDLOCK_WAIT> --exit-code`: exit 0 when everything is approved, 8 when still undecided at the timeout, 9
when something was rejected or is otherwise not installable ([exit codes](../cli.md#exit-codes)). The reason names
the project, commit and pipeline URL. Set `YARDLOCK_TARGET: sandbox` for merge-request pipelines. The `id_token`
expires with the job timeout, so keep `YARDLOCK_WAIT` below it. When the job's token carries the user who
ran the pipeline (`user_email`), that person cannot approve the request.

Notes:

- `id_tokens:aud` accepts CI/CD variables, so `YARDLOCK_AUDIENCE` sets the audience; it must equal the server's
  `YARDLOCK_CI_JWT_AUDIENCE`.
- The job's own `image:` is pulled by the runner, not by the job, so `.yardlock-docker` does not cover it. To pull
  job images through Yardlock, give the runner registry credentials (`DOCKER_AUTH_CONFIG`) with a static service-account token
  (`YARDLOCK_API_TOKENS_FILE`, see [getting a token](../cli.md#getting-a-token)).
- `.yardlock-cli` downloads from GitHub. For runners without internet access, set `YARDLOCK_CLI_BASE_URL` to a
  mirror that serves the same file names, such as a Yardlock [raw feed](raw.md).
- The Terraform setup uses `TF_TOKEN_<host>`, which cannot name a host with a port; for such a server put a
  `credentials "<host:port>"` block into the config file instead (see [terraform.md](terraform.md#cli-configuration)).

## GitHub Actions

[`examples/ci/github/yardlock.yml`](../../examples/ci/github/yardlock.yml) is a complete workflow. The job needs
`permissions: id-token: write`, then:

1. installs the CLI with `gh release download`, checks `SHA256SUMS` and runs `gh attestation verify`;
2. fetches an OIDC token for the audience `YARDLOCK_AUDIENCE` from `ACTIONS_ID_TOKEN_REQUEST_URL`, masks it and puts it
   into `YARDLOCK_TOKEN`;
3. runs the same lockfile check as the GitLab template (`yardlock diff`, then `yardlock why` per entry that is not
   approved) and fails with an `::error::` annotation that names the `yardlock request` command;
4. writes an npmrc for the feed and runs `npm ci`.

The token is valid for minutes, not for the whole job: fetch it again before steps that run later or wait long, and
see [terraform.md](terraform.md#github-actions) for `request --wait` and the Terraform `credentials` setup. Docker is
the same as on GitLab: `printf '%s' "$YARDLOCK_TOKEN" | docker login <host> --username token --password-stdin`.

## Without the template

`yardlock setup <npm|terraform|docker|...> --feed <feed>` prints the same client configuration for any shell, and
`--write` writes it into files (see [cli.md](../cli.md#client-configuration-yardlock-setup)).
