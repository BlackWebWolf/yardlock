# Raw binaries

Route: `GET https://<host>/<feed>/raw/<package...>/<version>/<file>`; the last two segments are version and file name, everything before is the package name.

```sh
curl -fsSLO -H "Authorization: Bearer $YARDLOCK_TOKEN" \
  "https://yardlock.example.com/prod/raw/kubernetes/kubectl/v1.33.0/kubectl?sha256=<64-hex>"
```

`?sha256=` makes the download conditional on the pinned digest:

- digest matches: 200, with `X-Yardlock-Digest: sha256:<hex>`.
- digest differs: 409 `expected sha256 <want>, pinned <have>`.
- not 64 hex characters: 400.

Compute the hash once from a trusted source and keep it in your repo next to the URL. Without `?sha256=` you get whatever Yardlock pinned at first fetch, which is still immutable, but the client does no check of its own: add `sha256sum -c` after the download.

Unapproved or unknown files return 404 as plain text, `not approved in this feed: <key>` plus `request it at: <url>`, and the header `X-Yardlock-Request-URL` (`<public>/requests/new?feed=<feed>&format=<format>&package=<package>&version=<version>`). A blob whose upstream bytes changed since pinning is also answered 404 and alerts the operator ([runbook](../runbooks/digest-mismatch.md)).

Status: mounted by `yardlock serve` under `/<feed>/raw/`; tools are defined in the JSON file named by `YARDLOCK_RAW_ARTIFACTS_FILE`. A `yardlock fetch` command is mentioned in `docs/product.md` and is planned (it does not exist).

A feed in shadow mode serves unapproved versions and only records them; see [shadow mode](../runbooks/shadow-mode.md).
