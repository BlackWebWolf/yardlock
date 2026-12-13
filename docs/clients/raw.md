# Raw binaries

Route: `GET https://<host>/<feed>/raw/<package...>/<version>/<file>`; the last two segments are version and file name, everything before is the package name.

```sh
curl -fsSLO -H "Authorization: Bearer $YARDLOCK_TOKEN" \
  "https://yardlock.example.com/prod/raw/kubernetes/kubectl/v1.33.0/kubectl?sha256=<64-hex>"
```

`YARDLOCK_TOKEN` is your personal API token ([getting a token](../cli.md#getting-a-token)).

`?sha256=` makes the download conditional on the pinned digest:

- digest matches: 200, with `X-Yardlock-Digest: sha256:<hex>`.
- digest differs: 409 `expected sha256 <want>, pinned <have>`.
- not 64 hex characters: 400.

Compute the hash once from a trusted source and keep it in your repo next to the URL. Without `?sha256=` you get whatever Yardlock pinned at first fetch, which is still immutable, but the client does no check of its own: add `sha256sum -c` after the download.

Unapproved or unknown files return 404 as plain text, `not approved in this feed: <key>` plus `request it at: <url>`, and the header `X-Yardlock-Request-URL` (`<public>/requests/new?feed=<feed>&format=<format>&package=<package>&version=<version>`). A blob whose upstream bytes changed since pinning is also answered 404 and alerts the operator ([runbook](../runbooks/digest-mismatch.md)).

## Configuring tools

Raw tools have no registry to list them, so the operator names each one in the JSON file given by
`YARDLOCK_RAW_ARTIFACTS_FILE` (gateway and jobs worker). Only configured tools can be requested; the gateway lists
them in the catalog at start, so search, the web UI and the [MCP server](ai-agents.md) show them before any
version is downloaded.

```json
[
  {
    "package": "jqlang/jq",
    "url": "https://github.com/jqlang/jq/releases/download/jq-{version}/jq-{os}-{arch}",
    "checksum": "https://github.com/jqlang/jq/releases/download/jq-{version}/sha256sum.txt",
    "platforms": [{"os": "linux", "arch": "amd64"}, {"os": "linux", "arch": "arm64"}]
  }
]
```

| Field | Meaning |
|---|---|
| `package` | Name in URLs and requests, e.g. `jqlang/jq` |
| `url` | Download URL template; `{version}`, `{os}` and `{arch}` are substituted. The file name must differ per platform |
| `checksum` | Template of the publisher's checksum file (`<hash>  <file>` lines, or one bare hash), sha256 or sha512 |
| `signature`, `publisherKey` | Detached GPG signature template (of the checksum file when set, else of the artifact) and the pinned armored public key |
| `platforms` | Every `{os, arch}` pinned for each version |

Each tool needs `checksum`, `signature` or both: Yardlock refuses to pin a file it cannot check against the
publisher. A request for a version is accepted when the publisher serves it (the checksum file must list the
file; without a checksum, the artifact URL must answer); the fetch job then pins every platform.

The local stack (`make try`, `make local-up`) configures jq from `deploy/local/raw-artifacts.json`.

Status: mounted by `yardlock serve` under `/<feed>/raw/`. A `yardlock fetch` command is mentioned in `docs/product.md` and is planned (it does not exist).

A feed in shadow mode serves unapproved versions and only records them; see [shadow mode](../runbooks/shadow-mode.md).
