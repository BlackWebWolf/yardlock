# npm

Route: `https://<host>/<feed>/npm/<package>` (metadata) and `.../<package>/-/<file>.tgz` (tarballs). Scoped names work as `@scope/name` or `@scope%2fname`. Metadata is rewritten per feed: only approved versions are listed and tarball URLs point back at the feed.

## .npmrc

```ini
registry=https://yardlock.example.com/prod/npm/
//yardlock.example.com/prod/npm/:_authToken=${YARDLOCK_TOKEN}
```

`yardlock setup npm --feed prod` prints these lines for your server; `--write` writes them to
`~/.config/yardlock/npmrc` (0600) and prints `export NPM_CONFIG_USERCONFIG=...`. The token stays a `${YARDLOCK_TOKEN}`
reference that npm expands when it reads the file. `--ca <file>` adds `cafile=` for a CA that is not publicly
trusted (the local stack).

Per-scope routing, keeping other scopes on the default registry:

```ini
@myorg:registry=https://yardlock.example.com/prod/npm/
```

`YARDLOCK_TOKEN` is an API token (`ylk_...`; [getting a token](../cli.md#getting-a-token)), in GitLab CI an id_token whose audience equals `YARDLOCK_CI_JWT_AUDIENCE` (see [terraform.md](terraform.md#gitlab-ci)), or in GitHub Actions an OIDC token whose audience equals `YARDLOCK_GITHUB_OIDC_AUDIENCE` (see [terraform.md](terraform.md#github-actions)). Never commit the token. For a ready-made pipeline setup (npmrc, lockfile check) see [CI pipelines](ci.md).

## Installs

Use `npm ci` in CI: it installs exactly what `package-lock.json` lists. Lock-file `resolved` URLs should point at the feed; regenerate with `npm install --package-lock-only` after changing `registry`. The `integrity` hashes in the lock file are checked by npm against the served tarball.

## Blocked install

For every client's error messages in one place, see [My install was blocked](../blocked.md).

A package or version that is not approved in the feed gives HTTP 404 with:

```json
{"error": "version 4.17.99 of lodash is not approved in this feed; request it at https://yardlock.example.com/requests/new?feed=prod&format=npm&package=lodash&version=4.17.99", "request_url": "https://yardlock.example.com/requests/new?..."}
```

and the header `X-Yardlock-Request-URL`. npm prints the `error` text after `404 Not Found - GET <url>`, so the request URL appears in the install output; open it to request approval. You see this message when no version of the package is approved (`no approved version of <name> in this feed`), or when a tarball of an unapproved version is fetched directly (for example from an existing lockfile).

When some versions of the package are approved, the feed serves a packument that lists only those versions. `npm install lodash@4.17.99` then fails before any tarball request, with npm's own message and no Yardlock text:

```
npm error code ETARGET
npm error notarget No matching version found for lodash@4.17.99.
```

Semver ranges also resolve only among approved versions, so a range can silently stay on an older version. To find out why a version is missing and how to request it, run:

```sh
yardlock why npm lodash 4.17.99 --feed prod
```

It prints the version's state in each feed: approved, pending (with the request link and the policy's reasons, such as a release-age hold), rejected, expired, revoked or not yet requested. When the version can be requested, it also prints the `yardlock request pkg ...` command and the request form URL. Set `YARDLOCK_URL`, `YARDLOCK_TOKEN` and, to skip `--feed`, `YARDLOCK_FEED`.

Status: mounted by `yardlock serve` under `/<feed>/npm/`. Pin registry keys with `YARDLOCK_NPM_KEYS_FILE` (a `/-/npm/v1/keys` document); `YARDLOCK_NPM_ALLOW_UNSIGNED=true` accepts unsigned versions (integrity is still enforced).

A feed in shadow mode serves unapproved versions and only records them; see [shadow mode](../runbooks/shadow-mode.md).
