# Terraform / OpenTofu

Route: `https://<host>/<feed>/terraform/providers/<hostname>/<namespace>/<type>/{index.json|<version>.json|archives/<file>}`.
Only the default registry hostname `registry.terraform.io` is answered. Only approved versions are listed.

## CLI configuration

`~/.terraformrc`, or any file pointed to by `TF_CLI_CONFIG_FILE`:

```hcl
provider_installation {
  network_mirror {
    url = "https://yardlock.example.com/prod/terraform/providers/"
  }
  direct {
    exclude = ["*/*"]   # never fall back to the public registry
  }
}

credentials "yardlock.example.com" {
  token = "ylk_..."     # API token; see Authentication
}
```

`yardlock setup terraform --feed prod` prints this for your server (`--modules` adds the module `host` block below).
With `--write` it writes `~/.config/yardlock/terraformrc` (0600) and prints `export TF_CLI_CONFIG_FILE=...`; the token
stays in `TF_TOKEN_<host>="$YARDLOCK_TOKEN"`, except for a server URL with a port, which `TF_TOKEN_*` cannot name:
then the token goes into the file's `credentials` block. On macOS Terraform ignores `SSL_CERT_FILE`; `--ca <file>`
prints the keychain command for a CA that is not publicly trusted.

Use the feed that matches the environment (`prod`, `staging`, `sandbox`). A version that is not approved in the feed returns 404 with a JSON body `{"error": "...", "request_url": "..."}` and an `X-Yardlock-Request-URL` header. `terraform init` (checked with 1.14) never prints the body of a mirror response: a 404 shows as `provider registry.terraform.io/<ns>/<type> was not found in any of the search locations` followed by the mirror URL. Run `yardlock why terraform <namespace>/<type> <version> --feed <feed>` to see whether the version is pending, rejected, revoked or not yet requested, with the request link or the `yardlock request` command to file one. You can also request approval from the web UI at `<public>/requests/new?feed=<feed>&format=<format>&package=<package>&version=<version>`; `curl -i <mirror url>/<version>.json` shows the exact link.

## Lock files

Each mirrored archive advertises `zh:<sha256 of zip>` and an `h1:` hash. Generate the lock file against the mirror so both are recorded:

```sh
terraform providers lock -net-mirror=https://yardlock.example.com/prod/terraform/providers/ \
  -platform=linux_amd64 -platform=linux_arm64 -platform=darwin_arm64
```

Commit `.terraform.lock.hcl`. If upstream later re-publishes different bytes for a pinned version, Yardlock refuses to serve it and the lock-file hash protects clients that already hold the old zip (see [digest mismatch](../runbooks/digest-mismatch.md)).

## Authentication

Requests carry `Authorization: Bearer <token>`: an API token (prefix `ylk_`; [getting a token](../cli.md#getting-a-token)) or a GitLab CI job JWT. In Terraform use the `credentials` block above or `TF_TOKEN_yardlock_example_com` (dots become underscores). Terraform sends these credentials only for the mirror's JSON; the archive URL in `<version>.json` is a presigned blob URL valid for 5 minutes, or, with `YARDLOCK_BLOB_DOWNLOADS=stream` or the `fs` blob backend, a signed gateway URL valid for 10 minutes that needs no credentials.

## GitLab CI

Configure the server with `YARDLOCK_CI_JWT_ISSUER` (e.g. `https://gitlab.example.com`), `YARDLOCK_CI_JWT_AUDIENCE` (any string you choose, e.g. `yardlock`) and `YARDLOCK_CI_JWT_NAMESPACES` (comma-separated group/project paths allowed to authenticate; required, because on a shared GitLab any project can mint a token with your audience). The JWT must be signed by the issuer's JWKS and its `project_path` must equal an allowed namespace or sit below it.

```yaml
plan:
  image: hashicorp/terraform:1.14
  id_tokens:
    YARDLOCK_JWT:
      aud: yardlock          # must equal YARDLOCK_CI_JWT_AUDIENCE
  script:
    - export TF_CLI_CONFIG_FILE="$PWD/ci.tfrc"
    - |
      cat > "$TF_CLI_CONFIG_FILE" <<RC
      provider_installation {
        network_mirror { url = "https://yardlock.example.com/prod/terraform/providers/" }
        direct { exclude = ["*/*"] }
      }
      credentials "yardlock.example.com" { token = "$YARDLOCK_JWT" }
      RC
    - terraform init -lockfile=readonly
```

An include-able GitLab template with this setup, a lockfile check and a request job is in [CI pipelines](ci.md).
`CI_JOB_JWT_V2` (older GitLab) works too if its `aud` matches; prefer `id_tokens`. Pipeline principals are identified as `gitlab:project/<project_id>`.

CI only asks. A pipeline may request (`yardlock request`), `diff`, `why` and read; approving, rejecting and promoting
are for people and return 403 to a pipeline, so `YARDLOCK_CI_JWT_GROUPS` needs no approver groups. A request targets the
end of the promotion chain (normally prod) and is decided feed by feed; when that chain reaches a feed with
`require_protected_ref` (staging and prod by default), the pipeline must run on a protected ref. A merge-request
pipeline can still ask for a sandbox-only version with `--target sandbox`. When the job token carries the triggering
user (`user_email`), that user is recorded as an origin requester and cannot approve any step of the request.

## GitHub Actions

Workflows authenticate with their GitHub Actions OIDC token, verified against the keys of
`https://token.actions.githubusercontent.com/.well-known/jwks`. Configure the server with
`YARDLOCK_GITHUB_OIDC_AUDIENCE` (any string you choose, e.g. `yardlock`; the workflow asks for it) and
`YARDLOCK_GITHUB_OIDC_REPOSITORIES` (owners such as `acme` or repositories such as `acme/app`; required, because any
GitHub repository can mint a token with your audience). Pin IDs with `acme:<repository_owner_id>` or
`acme/app:<repository_id>` so a deleted and re-registered name is refused. Workflow principals are identified as
`github:repo/<repository_id>` and carry `repository`, `ref`, `actor`, `workflow_ref`, `environment`, `event_name` and
`run_id`. All variables are in [configuration.md](../configuration.md#authentication-and-sessions); the chart takes them
under `config.githubOidc`.

```yaml
name: lock
on: {push: {branches: [main]}}
permissions:
  contents: read
  id-token: write            # lets the job request an OIDC token
jobs:
  request:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - run: go install github.com/BlackWebWolf/yardlock/cmd/yardlock@latest   # or pin a release
      - name: Fetch the OIDC token
        run: |
          token=$(curl -fsS -H "Authorization: Bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
            "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=yardlock" | jq -r .value)   # audience = YARDLOCK_GITHUB_OIDC_AUDIENCE
          echo "::add-mask::$token"
          echo "YARDLOCK_TOKEN=$token" >> "$GITHUB_ENV"
      - name: Request the providers in the lock file
        env: {YARDLOCK_URL: "https://yardlock.example.com"}
        run: yardlock request .terraform.lock.hcl --feed prod --reason "lock update $GITHUB_SHA" --exit-code --wait=20m
```

The token is short-lived (minutes) and `--wait` keeps polling with it, so for long waits fetch a fresh token and call
`yardlock status <id> --wait --exit-code`. The same token works as the Terraform `credentials` token, like the GitLab
example above.

The same rules as for GitLab apply: CI only asks, and promote and every decision return 403.

**Protected refs.** GitHub's OIDC token has no `ref_protected` claim (checked against GitHub's claim reference,
2026-12), and Yardlock never reads one from a GitHub token. A workflow counts as protected only when its `ref` is in
`YARDLOCK_GITHUB_OIDC_PROTECTED_REFS` (full refs, a trailing `*` matches a prefix: `refs/heads/main,refs/tags/v*`) or
its `environment` is in `YARDLOCK_GITHUB_OIDC_PROTECTED_ENVIRONMENTS`. Yardlock cannot see GitHub's branch protection,
so protect those refs on GitHub yourself (branch protection, tag rulesets), and for environments set deployment branch
rules or required reviewers. `pull_request_target` and `workflow_run` runs report the default branch as `ref` although
anyone who opens a pull request can trigger them, so they are never protected through the ref list. Without either
list no workflow is protected, and requests whose chain reaches a `require_protected_ref` feed get 403
`protected_ref_required`; `--target sandbox` still works.

**Four-eyes.** The run's `actor` is recorded as origin requester `github:<login>`. Reviewers sign in with an
identity provider, not GitHub, so a GitHub login matches nobody by itself: map logins to the verified email the person
signs in with in `YARDLOCK_GITHUB_OIDC_ACTOR_EMAILS` (`octocat=octo@example.com`). A mapped actor is also recorded as
`email:<address>`, and that person cannot approve any step of the request; an unmapped actor is not blocked. GitHub
logins can be renamed and reused, so keep the map current.

Status: mounted by `yardlock serve` under `/<feed>/terraform/`; every request must authenticate.

A feed in shadow mode serves unapproved versions and only records them; see [shadow mode](../runbooks/shadow-mode.md).

## Modules

Format `terraform-module`, a separate format from providers, so policy can require different checks for each. Package
names are `<namespace>/<name>/<system>` in lower case, e.g. `terraform-aws-modules/vpc/aws`. Route:
`https://<host>/<feed>/terraform-module/v1/<namespace>/<name>/<system>/{versions|<version>/download}` (the module
registry protocol). Upstream is `YARDLOCK_TERRAFORM_MODULE_UPSTREAM` (default `https://registry.terraform.io`; set
`https://registry.opentofu.org` for OpenTofu's registry).

The format is off by default. To enable it, add `terraform-module: [integrity]` under `required_scanners` in the
policy, then add `terraform-module` to `YARDLOCK_FORMATS` (chart: `config.formats`). With more than one gateway replica
also set `YARDLOCK_TERRAFORM_MODULE_URL_KEY` (chart: Secret `secrets.terraformModuleUrlKey`, default
`yardlock-terraform-module`, key `url-key`); without it each replica signs archive URLs with its own key.

### Choosing the feed

Keep the public source addresses in your code and point the default registry's module service at a feed with a
`host` block in the CLI configuration:

```hcl
host "registry.terraform.io" {      # registry.opentofu.org for tofu
  services = {
    "modules.v1" = "https://yardlock.example.com/prod/terraform-module/v1/"
  }
}

credentials "registry.terraform.io" {
  token = "ylk_..."
}
```

Terraform sends the credentials of the source's hostname (`registry.terraform.io`), not of Yardlock's. Providers are
unaffected: they keep using `provider_installation` above.

Alternatively, set `YARDLOCK_TERRAFORM_MODULE_DEFAULT_FEED`: Yardlock then answers `/.well-known/terraform.json` with
that feed, and sources written as `yardlock.example.com/<namespace>/<name>/<system>` resolve there (with
`credentials "yardlock.example.com"`). One feed per gateway host; use the `host` block for the others.

### What is served

`versions` lists only versions approved in the feed. `download` answers 204 with `X-Terraform-Get` pointing at a
Yardlock archive URL, never upstream, plus `//<dir>` for the module's directory in the archive. Terraform sends no
credentials for that URL, so it is signed (HMAC, valid 10 minutes, bound to feed, version and digest) and approval is
checked again when it is fetched. Set `YARDLOCK_TERRAFORM_MODULE_URL_KEY` (base64, at least 32 bytes) and share it
across gateway replicas; without it each process signs with its own random key and a URL from one replica fails on
another.

### Sources

The upstream registry returns a download location; Yardlock pins the archive it points at:

- HTTPS `.tar.gz`, `.tgz` and `.zip` archives, including `//subdir`, `?archive=` and `?checksum=sha256:`;
- GitHub git sources (`git::https://github.com/...?ref=`, `github.com/...`, `git@github.com:...`), fetched as the
  `codeload.github.com` tarball of the ref. The commit SHA from the tarball is recorded.

Any other source (other git hosts, `s3::`, `gcs::`, `hg::`, plain http, local paths) is refused: the request is
rejected with `unsupported module source`. The gateway and jobs worker need egress to the registry, to
`codeload.github.com` and to the archive hosts of the modules you use.

Each version keeps a provenance record of the location, archive URL, commit, module directory and archive digest. The
`integrity` check verifies the pinned archive against it (and the commit for GitHub sources). Modules have no
vulnerability check: the trivy check scans dependencies, not Terraform configuration; to scan modules add an
external check (see [checks](../checks.md)) that unpacks the `{file}` archive. When a pinned version is fetched again
and upstream now points elsewhere (a re-tagged ref, other bytes, a moved location), Yardlock records the audit event
`version.source_changed` and alerts, and keeps serving the pinned archive.

### Blocked versions

A version that is not approved is not listed, so `terraform init` fails at version selection
(`There is no available version of module ... which matches the given version constraint`). Download of an
unapproved version answers 403 with a registry error that Terraform prints, including the request link, and records a
blocked pull. Run `yardlock why terraform-module <namespace>/<name>/<system> <version> --feed <feed>` to see the state
and the request link. In a shadow feed all upstream versions are listed and unapproved ones are served from
quarantine and recorded.
