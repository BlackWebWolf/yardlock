# Go modules

Route: `https://<host>/<feed>/go/` speaks the [GOPROXY protocol](https://go.dev/ref/mod#goproxy-protocol):
`<module>/@v/list`, `<module>/@v/<version>.info`, `.mod`, `.zip` and `<module>/@latest`, with module paths and
versions case-encoded (`github.com/!burnt!sushi/toml`). Only versions approved in the feed are listed or served.

```sh
export GOPROXY=https://yardlock.example.com/prod/go
export GOFLAGS=-mod=mod
go build ./...
```

`yardlock setup go --feed prod` prints this configuration and the `GOAUTH` helper below for your server; with
`--write` it writes the helper (0700) into `~/.config/yardlock/` and prints the `export` lines.

Do not append `,direct` (or `|direct`): a refused version answers 404, and the go command then falls back to the
next entry, fetching the module straight from its origin. Keep GOPROXY to the feed alone and block direct egress.

## Authentication

The gateway takes `Authorization: Bearer <token>`, with your personal API token ([getting a token](../cli.md#getting-a-token)). The go command (1.24 and later) sends it through `GOAUTH`:

```sh
mkdir -p -m 700 "$HOME/.config/yardlock"
cat >"$HOME/.config/yardlock/goauth" <<'EOF'
#!/bin/sh
printf 'https://yardlock.example.com/\n\nAuthorization: Bearer %s\n\n' "$YARDLOCK_TOKEN"
EOF
chmod 700 "$HOME/.config/yardlock/goauth"
export GOAUTH="$HOME/.config/yardlock/goauth"
```

`GOAUTH` takes the path of the program itself. The word `command` in `go help goauth` is a placeholder, not a
keyword: `GOAUTH="command ..."` only works where a `command` binary exists (macOS) and fails elsewhere with 401.

`GOAUTH` headers are only sent over HTTPS. `.netrc` (Basic auth) is not accepted.

On macOS the go command verifies TLS against the keychain and ignores `SSL_CERT_FILE`, so a server whose CA is not
publicly trusted (the local stack) fails with `x509: certificate is not trusted`. `yardlock setup go --ca <file>`
prints the `security add-trusted-cert` command that trusts it for your user; it does not run it.

## Checksum database

Yardlock pins a version only after its zip and go.mod hash match the checksum database (`sum.golang.org` by
default, `YARDLOCK_GO_SUMDB`); a mismatch rejects the request. The lookup response is stored with the version and the
integrity check re-verifies the signed tree head and both hashes without network access.

Clients keep checking go.sum themselves: leave `GOSUMDB` at its default and do not set `GONOSUMDB` or `GOPRIVATE`
for public modules. The gateway proxies the configured checksum database under
`<feed>/go/sumdb/<name>/`, so the go command reaches it through `GOPROXY` even where `sum.golang.org` is blocked.

## Requesting versions

Request the module path and canonical version (`v1.2.3`, `v2.0.0+incompatible`, or a pseudo-version
`v0.0.0-20260102030405-abcdefabcdef`). A request for a branch or tag name (`master`, `v1.2`) is resolved upstream
to the version it names. Every module the build needs must be approved, including modules whose go.mod alone the
go command reads to build the module graph. Request a whole build from its `go.sum`:

```sh
yardlock request go.sum --feed prod --reason "service X dependencies"
yardlock request pkg go golang.org/x/text v0.21.0 --feed prod --reason "..."
yardlock why go golang.org/x/text v0.21.0 --feed prod
```

`go.sum` lists every module version, `go.mod` only its direct and minimal requirements (with a warning).

## Blocked downloads

A version that is not approved answers 404 with a plain-text body, which the go command prints:

```
go: example.com/lib@v1.4.0: reading https://yardlock.example.com/prod/go/example.com/lib/@v/v1.4.0.mod: 404 Not Found
	server response: yardlock: example.com/lib@v1.4.0 is not approved in this feed; request it at https://yardlock.example.com/requests/new?...
```

The refusal is recorded as a blocked pull. `@v/list` lists approved tagged versions (never pseudo-versions);
`@latest` answers the highest approved release, else pre-release, else pseudo-version. A module with nothing
approved answers 404 on both, so `go get <module>` names the request URL too.

A feed in shadow mode serves unapproved versions (pinned and checked against the checksum database first) and
records them as would-block; its `@v/list` is the upstream list. See [shadow mode](../runbooks/shadow-mode.md).

## Vulnerabilities

The `osv` check scans the module version itself (ecosystem Go): a stub go.mod requiring exactly that version, with
call analysis off. Its own dependencies are separate versions with their own requests and scans.

## Configuration

The format is off by default. To enable it, add `go: [integrity, vulnerability]` under `required_scanners` in the
policy, then add `go` to `YARDLOCK_FORMATS` (chart: `config.formats`).

| Variable | Default |
|---|---|
| `YARDLOCK_GO_UPSTREAM` | `https://proxy.golang.org` |
| `YARDLOCK_GO_SUMDB` | `sum.golang.org+033de0ae+Ac4zctda0e5eza+HJyk9SxEdh+s3Ux18htTTAD8OuAn8 https://sum.golang.org` |

Gateway and jobs need egress to both hosts (`networkPolicy.upstreamRegistryCIDRs` in the Helm chart).

Not supported: private modules (`GOPRIVATE`/`GONOSUMDB` passthrough, VCS fetches); modules the checksum database
does not know cannot be pinned.
