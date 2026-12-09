# npm

Route: `https://<host>/<feed>/npm/<package>` (metadata) and `.../<package>/-/<file>.tgz` (tarballs). Scoped names work as `@scope/name` or `@scope%2fname`. Metadata is rewritten per feed: only approved versions are listed and tarball URLs point back at the feed.

## .npmrc

```ini
registry=https://yardlock.example.com/prod/npm/
//yardlock.example.com/prod/npm/:_authToken=${YARDLOCK_TOKEN}
```

Per-scope routing, keeping other scopes on the default registry:

```ini
@myorg:registry=https://yardlock.example.com/prod/npm/
```

`YARDLOCK_TOKEN` is an API token (`ylk_...`) or, in GitLab CI, an id_token whose audience equals `YARDLOCK_CI_JWT_AUDIENCE` (see [terraform.md](terraform.md#gitlab-ci)). Never commit the token.

## Installs

Use `npm ci` in CI: it installs exactly what `package-lock.json` lists. Lock-file `resolved` URLs should point at the feed; regenerate with `npm install --package-lock-only` after changing `registry`. The `integrity` hashes in the lock file are checked by npm against the served tarball.

## Blocked install

A package or version that is not approved in the feed gives HTTP 404 with:

```json
{"error": "version 4.17.99 of lodash is not approved in this feed; request it at https://yardlock.example.com/requests/new?feed=prod&format=npm&package=lodash&version=4.17.99", "request_url": "https://yardlock.example.com/requests/new?..."}
```

and the header `X-Yardlock-Request-URL`. npm prints the `error` text after `404 Not Found - GET <tarball url>`, so the request URL appears in the install output; open it to request approval. When no version of the package is approved the message reads `no approved version of <name> in this feed`. Semver ranges resolve only among approved versions, so a range can silently stay on an older version.

Status: mounted by `yardlock serve` under `/<feed>/npm/`. Pin registry keys with `YARDLOCK_NPM_KEYS_FILE` (a `/-/npm/v1/keys` document); `YARDLOCK_NPM_ALLOW_UNSIGNED=true` accepts unsigned versions (integrity is still enforced).

A feed in shadow mode serves unapproved versions and only records them; see [shadow mode](../runbooks/shadow-mode.md).
