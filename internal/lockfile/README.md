# lockfile

Turns dependency manifests into the items of one batch request.

`Parse(filename, r)` picks the parser by file name:

| File name | Format | Notes |
|---|---|---|
| `package-lock.json`, `npm-shrinkwrap.json` | npm | v2/v3 `packages` map incl. nested and scoped entries; `link: true`, workspace, git and file entries skipped with a warning; v1 `dependencies` tree is best effort |
| `.terraform.lock.hcl` | terraform | `registry.terraform.io/` is dropped from the name; `h1:`/`zh:` hashes kept in `Hashes` |
| `Dockerfile`, `Dockerfile.*`, `*.dockerfile`, `Containerfile` | oci | `FROM` lines; `scratch`, earlier stage names and unresolvable `ARG`s skipped |
| other `*.yaml` / `*.yml` (compose, Kubernetes, Helm output) | oci | every string `image:` field in all documents |
| `yardlock-tools.yaml` | raw | see below |
| `go.sum` | go | every module version, including those with only a `/go.mod` line (the go command reads their go.mod); `h1:` hashes kept in `Hashes` |
| `go.mod` | go | `require` and versioned `replace` targets only, with a warning; prefer `go.sum` |

Images without a digest become tag items (a missing tag means `latest`) with a warning; the digest is resolved server-side.
Identical `format/package/version` entries appear once.

`ToCreateRequest(items, feeds, justification)` returns the body for the create-request endpoint
(at most 500 items; larger sets must be split by the caller).

## yardlock-tools.yaml

```yaml
tools:
  - name: hashicorp/terragrunt   # logical package name (required)
    version: 0.99.4              # required
    url: https://example.com/v{version}/tool_{os}_{arch}   # template, {version} {os} {arch} (required)
    sha256: <64 hex>             # optional; a warning is emitted when missing
```

Unknown keys are rejected.
