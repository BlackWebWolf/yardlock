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

Use the feed that matches the environment (`prod`, `staging`, `sandbox`). A version that is not approved in the feed returns 404 with a JSON body `{"error": "...", "request_url": "..."}` and an `X-Yardlock-Request-URL` header. `terraform init` (checked with 1.14) never prints the body of a mirror response: a 404 shows as `provider registry.terraform.io/<ns>/<type> was not found in any of the search locations` followed by the mirror URL. Run `yardlock why terraform <namespace>/<type> <version> --feed <feed>` to see whether the version is pending, rejected, revoked or not yet requested, with the request link or the `yardlock request` command to file one. You can also request approval from the web UI at `<public>/requests/new?feed=<feed>&format=<format>&package=<package>&version=<version>`; `curl -i <mirror url>/<version>.json` shows the exact link.

## Lock files

Each mirrored archive advertises `zh:<sha256 of zip>` and an `h1:` hash. Generate the lock file against the mirror so both are recorded:

```sh
terraform providers lock -net-mirror=https://yardlock.example.com/prod/terraform/providers/ \
  -platform=linux_amd64 -platform=linux_arm64 -platform=darwin_arm64
```

Commit `.terraform.lock.hcl`. If upstream later re-publishes different bytes for a pinned version, Yardlock refuses to serve it and the lock-file hash protects clients that already hold the old zip (see [digest mismatch](../runbooks/digest-mismatch.md)).

## Authentication

Requests carry `Authorization: Bearer <token>`: an API token (prefix `ylk_`) or a GitLab CI job JWT. In Terraform use the `credentials` block above or `TF_TOKEN_yardlock_example_com` (dots become underscores). Terraform sends these credentials only for the mirror's JSON; the archive URL in `<version>.json` is a presigned blob URL valid for 5 minutes (with the `fs` blob backend it is the authenticated `archives/` route, which `terraform init` cannot use).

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

`CI_JOB_JWT_V2` (older GitLab) works too if its `aud` matches; prefer `id_tokens`. Pipeline principals are identified as `gitlab:project/<project_id>`.

Status: mounted by `yardlock serve` under `/<feed>/terraform/`; every request must authenticate.

A feed in shadow mode serves unapproved versions and only records them; see [shadow mode](../runbooks/shadow-mode.md).
