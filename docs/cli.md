# CLI for scripts

`yardlock` client commands read the server from `--url` or `YARDLOCK_URL` and the token from `--token` or
`YARDLOCK_TOKEN` ([getting a token](#getting-a-token)); `yardlock <command> --help` lists each command's flags. This page covers what scripts and CI jobs
rely on: exit codes, waiting for a decision and the JSON shapes, plus `yardlock setup` for client configuration.

## Install

Every release on GitHub carries the CLI for Linux and macOS (amd64, arm64) and Windows (amd64) as
`yardlock_<version>_<os>_<arch>.tar.gz` (`.zip` for Windows), each with the binary, `LICENSE` and `README.md`, plus a
`SHA256SUMS` file. The archives and the binaries in them have GitHub artifact attestations (SLSA build provenance)
that tie them to the release workflow of this repository.

```sh
VERSION=v0.4.0 OS=linux ARCH=amd64        # OS: linux, darwin; ARCH: amd64, arm64
FILE="yardlock_${VERSION#v}_${OS}_${ARCH}.tar.gz"
curl -fsSLO "https://github.com/BlackWebWolf/yardlock/releases/download/${VERSION}/${FILE}"
curl -fsSLO "https://github.com/BlackWebWolf/yardlock/releases/download/${VERSION}/SHA256SUMS"
sha256sum -c --ignore-missing SHA256SUMS  # macOS: shasum -a 256 -c --ignore-missing SHA256SUMS
gh attestation verify "$FILE" --repo BlackWebWolf/yardlock
tar -xzf "$FILE" yardlock
install -m 0755 yardlock ~/.local/bin/    # or sudo install -m 0755 yardlock /usr/local/bin/
yardlock version
```

`gh attestation verify` also accepts the extracted binary. On Windows, unzip `yardlock.exe`, compare
`Get-FileHash yardlock_<version>_windows_amd64.zip` with its `SHA256SUMS` line and put the folder on `PATH`. A
binary downloaded with a browser on macOS is quarantined; `xattr -d com.apple.quarantine yardlock` clears it.

With Go installed, `go install github.com/BlackWebWolf/yardlock/cmd/yardlock@v0.4.0` (or `@latest`) builds it from
source into `$(go env GOPATH)/bin`; `yardlock version` then reports the module version. The module needs the Go
release named in `go.mod`, which the `go` command downloads by itself unless `GOTOOLCHAIN=local` is set.

To build the same archives from a checkout, without attestations: `make release-local` (into `dist/`).

## Getting a token

npm, Terraform, Go, Helm, Docker and the CLI authenticate with an API token. Create your own in the web UI: open the
user menu (your name, top right), choose **API tokens**, give the token a name and a lifetime, and select
**Create token**. The token is shown once, with the line to paste into your shell:

```sh
export YARDLOCK_TOKEN=ylk_...
yardlock setup npm --feed prod     # or go, terraform, helm, docker; see below
```

- **Lifetime.** 90 days unless you choose otherwise, at most `YARDLOCK_API_TOKEN_MAX_TTL` (default 365 days). A user
  has at most `YARDLOCK_API_TOKEN_MAX_ACTIVE` (default 20) live tokens.
- **What it can do.** A token acts as you, with the groups you hold at the moment it is used, not those you held when
  you created it. If an administrator removes you from a group, your tokens lose it at once; the four-eyes rule treats
  a token as you, so you cannot approve your own request with it either. Groups that come from your identity
  provider are those of your last sign-in or session re-check: a group removed only at the identity provider reaches
  your tokens the next time you sign in, or when an administrator revokes the tokens.
- **What it cannot do.** A token cannot create tokens, list or end sessions, or use the admin endpoints; those need
  a signed-in browser session.
- **Revoke.** On the same page, **Revoke** ends a token at once. Administrators see and revoke a user's tokens under
  **Users & groups**. Creating and revoking are recorded in the audit log; the secret never is.
- **Format.** `ylk_` followed by 43 characters from `[0-9A-Za-z]` (about 256 bits). Yardlock stores only its SHA-256
  and the first 10 characters, which the UI shows to tell tokens apart. Secret scanners can match
  `ylk_[0-9A-Za-z]{43}`.

Service accounts and shared automation keep using the static tokens file (`YARDLOCK_API_TOKENS_FILE`, see the
[key rotation runbook](runbooks/key-rotation.md)); CI pipelines use their own OIDC tokens ([CI pipelines](clients/ci.md)).

## Exit codes

| Code | Meaning |
|---|---|
| 0 | success |
| 1 | generic failure; `diff`: an entry is missing |
| 2 | usage error |
| 3 | not authenticated or not allowed |
| 4 | not found |
| 5 | invalid input |
| 6 | conflict (already decided, not approved, digest mismatch, approval without scan results) |
| 7 | server or network error |
| 8 | `--exit-code`: still undecided (scanning, in review, held by the release-age gate); `--wait`: timed out |
| 9 | `--exit-code`: decided, and not installable (rejected, revoked, expired, partly approved, never requested) |

By default `request`, `status` and `why` exit 0 whenever they could ask the server, whatever the version's state.
`--exit-code` makes the state the exit code: 0 only when every item of the request is approved, or when the version
is approved in every `--feed` asked. When some answers are undecided and others refused, 9 wins: waiting will not
make the refused ones installable.

```sh
yardlock why npm lodash 4.17.21 --feed prod --exit-code   # 0 approved, 8 pending, 9 not installable
```

## Waiting for a decision

`--wait` polls every 5 seconds until the request (`request`, `status`) or the version in every asked feed (`why`) is
decided, then prints the final state. The timeout is 30 minutes; `--wait=DURATION` sets another (`--wait=15m`;
write it with `=`, `--wait 15m` reads `15m` as an argument). On timeout the command prints what it saw last and exits
8, with or without `--exit-code`. `why --wait` only waits while an open request holds the version: a version that was
never requested is decided ("requestable") at once.

```sh
yardlock request package-lock.json --feed staging --reason "..." --wait=20m --exit-code
yardlock status 1234 --wait --exit-code --json > request.json
```

`request --wait` waits for each request it filed in turn. Progress lines go to stderr.

## Findings

`yardlock status <id>` shows one line per check with the number of findings. `--findings` adds every finding: the
version, check, rule id (CVE, GHSA, heuristic rule), severity, location inside the artifact and title. The full
record (description, fixed-in version, URL) is in `status --json` under `scans[].findings`.

## Approving without scan results

`yardlock approve` refuses a version no check has reported on since it was requested, typically one whose scan did
not finish in time (rule `pipeline.scan-timeout` in `yardlock why`): the server answers 409 `scans_missing` and the CLI
exits 6. When scan results arrive later, policy decides the item again on its own (auto-approve, reject on a failing
scan, or review with the real reasons), so waiting is usually the answer. To approve anyway, add `--override-scans`;
the override is recorded as `override_scans` in the decision's audit event.

Two other refusals of `approve` in a request chain: 409 `held` for a step the feed's release-age gate holds (nobody
can waive the gate; policy decides the step when the hold ends) and 409 `step_not_open` for a feed the chain has not
reached yet (decide the earlier step first).

## JSON shapes

`--json` prints the server's own objects (api/openapi.yaml) unchanged, so the shape differs by command:

| Command | Shape |
|---|---|
| `request --json` | array of Request objects: one per batch of up to 500 items, so a large lockfile files several requests |
| `status --json`, `approve --json`, `reject --json` | one Request object, the same shape as each element of `request --json` |
| `why --json` | the version resolve object: `known`, `resolved` (`id`, `version`, `digest`, `display_version`, `state`, `expires_at`), `revocation`, `feeds[]` (`feed`, `state`, `request_id`; for an approved version also `pending_revocation` `{deadline, findings}` or null and `accepted_findings`), `can_request` |
| `accept-risk --json` | `{feed, finding, reason, accepted_by, accepted_at}` |
| `diff --json` | `{feed, summary: {approved, pending, missing}, entries[]}` |
| `export --format json` | array of `{format, package, version, digest, tags, approved_at, expires_at}`; `tags` lists the version's aliases (OCI tags, npm dist-tags) and is left out when there are none |

To treat both alike, wrap the status object in a list (`yardlock status 1234 --json | jq '[.]'`). Feed states in
`why --json` are `approved`, `pending`, `requestable`, `unknown`, `rejected`, `expired` and `revoked`; request
outcomes (`outcome_summary.state`) are `scanning`, `in_review`, `approved`, `partly_approved`, `rejected`, `revoked`,
`lapsed` and `cancelled`.

## Approved, then vulnerable: yardlock accept-risk

When a re-scan finds a new advisory on an approved version and the feed's `monitor.revoke_after` schedules a
revocation, `why` (per feed) and `status` (per approved item) print the deadline and the finding ids. An approver of
that feed who decides the risk is acceptable records it:

```sh
yardlock accept-risk 1234 --feed prod --finding CVE-2026-1234 --reason "not reachable: we never parse untrusted YAML"
```

It cancels the pending revocation for that finding in that feed, stops further notifications for it there and is
audited as `finding.accept`. Pipelines cannot accept. See [product.md](product.md#approved-then-vulnerable).

## Client configuration: yardlock setup

```sh
yardlock setup <npm|go|terraform|helm|docker|containerd|all> --feed prod [--write [--dir DIR]] [--ca FILE]
```

Prints the client configuration of the per-format pages ([npm](clients/npm.md), [Go](clients/go.md),
[Terraform](clients/terraform.md), [Helm](clients/helm.md), [Docker/OCI](clients/docker.md)) for the server in
`--url`/`YARDLOCK_URL` and the feed in `--feed`/`YARDLOCK_FEED`. It never prints the token: the configuration refers
to `${YARDLOCK_TOKEN}` (npm expands it, the `GOAUTH` helper reads it at run time, Terraform reads
`TF_TOKEN_<host>="$YARDLOCK_TOKEN"`, Helm and Docker take it on the command line from the variable).

`--write` writes the files that belong to the user into `--dir` (default `~/.config/yardlock`, mode 0700) and prints
the `export` lines that point the tools at them; it never edits `~/.npmrc` or `~/.terraformrc`:

| Format | File | Mode | Export |
|---|---|---|---|
| npm | `npmrc` | 0600 | `NPM_CONFIG_USERCONFIG` |
| go | `goauth` (the `GOAUTH` program; `GOAUTH` is its path, not `command <path>`) | 0700 | `GOPROXY`, `GOFLAGS`, `GOAUTH` |
| terraform | `terraformrc` | 0600 | `TF_CLI_CONFIG_FILE`, `TF_TOKEN_<host>` |

Terraform cannot name a host with a port in `TF_TOKEN_*`, so for such a server URL (the local stack's
`yardlock.localhost:8443`) `--write` puts the token into the file's `credentials` block; the file is 0600 and the token
is still not printed. Helm, Docker and containerd configuration is system or tool state: `--write` leaves it to you.

Options: `--repo ALIAS` (helm, repeatable) names the classic repositories the server maps; `--modules` (terraform)
also routes `registry.terraform.io` modules to the feed. `containerd` prints the node's
`/etc/containerd/certs.d/docker.io/hosts.toml` with Yardlock as `server`, so there is no fallback to Docker Hub; the
gateway serves those names from `YARDLOCK_OCI_DEFAULT_FEED` (see [securing your environment](securing-your-environment.md)).

`--ca FILE` is for a server whose CA is not publicly trusted, such as the local stack (`deploy/local/.state/ca.crt`):
npm gets `cafile=`, Docker and containerd the `certs.d` steps. Go, Terraform and Helm on macOS ignore
`SSL_CERT_FILE` and verify against the keychain; `setup` prints the `security add-trusted-cert` command that trusts
the CA for your user, and does not run it. On Linux it prints `export SSL_CERT_FILE=FILE`.
