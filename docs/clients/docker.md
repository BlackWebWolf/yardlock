# Docker / OCI

Yardlock serves one registry at the host root (`https://<host>/v2/`). The feed is the first element of the repository name:

```sh
docker login yardlock.example.com            # username: anything, password: ylk_ API token or CI job JWT
docker pull yardlock.example.com/prod/library/alpine:3.20
```

Docker, containerd and BuildKit always request `/v2/...` at the registry host, so no per-feed hostname or proxy is needed.

## Name mapping

The name is `<feed>/<repository>`; the repository part maps to the upstream:

| Pull | Upstream |
|---|---|
| `<host>/prod/alpine:3.20` | `docker.io/library/alpine` (single-segment names get `library/`) |
| `<host>/prod/library/alpine:3.20` | `docker.io/library/alpine` |
| `<host>/prod/alpine/terragrunt:1.0` | `docker.io/alpine/terragrunt` |
| `<host>/prod/ghcr.io/org/app:v1` | `ghcr.io/org/app` (first segment with a dot or colon, or `localhost`, is a registry host) |

`index.docker.io` and `registry-1.docker.io` are treated as `docker.io`. An unknown feed answers `NAME_UNKNOWN`. `GET /v2/_catalog` lists the `<feed>/<repository>` names that have approved images.

Yardlock only pulls from `docker.io`, `ghcr.io`, `quay.io`, `registry.k8s.io`, `gcr.io`, `public.ecr.aws`, `mcr.microsoft.com` and the hosts named in `YARDLOCK_OCI_ENDPOINTS` (add `registry.corp.example=registry.corp.example` to admit a private registry). Image names are client input; other hosts are refused so a name cannot point the gateway at internal addresses.

## BuildKit / Dockerfile

```dockerfile
FROM yardlock.example.com/prod/golang:1.26-alpine@sha256:<digest> AS build
```

Always pin by digest. Approval is per digest; tags are only aliases. When a tag is moved upstream to a new digest, the old approval does not follow it: resolving the tag in a feed only succeeds if the digest it points to is approved there, otherwise the manifest request returns 404 `MANIFEST_UNKNOWN` ("manifest not approved in this feed") with the request URL appended to `errors[0].message` (so `docker pull` and `crane` print it), in `errors[0].detail.request_url` and in `X-Yardlock-Request-URL`. Request the new digest, or keep pulling by the old digest. Tag listing (`/tags/list`) shows only tags whose digest is approved in the feed.

## Authentication

The registry uses the Docker token flow:

1. An unauthenticated `GET /v2/` or resource request answers `401` with `WWW-Authenticate: Bearer realm="https://<host>/v2/token",service="yardlock"` (plus `scope="repository:<feed>/<repo>:pull"` on resources).
2. The client calls `GET /v2/token` with HTTP Basic. The password is a `ylk_` API token or a CI job JWT; the username is ignored.
3. Yardlock returns a signed bearer token valid for 5 minutes, scoped to pull on the requested repositories. The client sends it as `Authorization: Bearer ...`.

`docker login` does this transparently; in CI pass the job JWT as the password (`docker login -u ci --password-stdin yardlock.example.com`). Push scopes are always refused (the registry is read-only). Anonymous pull is off by default and can be enabled in the server config.

Status: mounted by `yardlock serve` at `/v2/`. The server refuses to start without `YARDLOCK_OCI_TOKEN_KEY` (base64, at least 32 bytes) unless `YARDLOCK_OCI_ANONYMOUS_PULL=true`. Upstream mirrors: `YARDLOCK_OCI_ENDPOINTS=docker.io=mirror.internal:5000`; credentials: `YARDLOCK_OCI_<HOST>_USERNAME`/`_PASSWORD`.

Layers stream through the gateway by default, with `Range` support. `YARDLOCK_REQUEST_TIMEOUT` (default 60s) bounds API and manifest requests; a blob download is cut only when no bytes flow for that long, so large layers on slow links complete. With `YARDLOCK_OCI_PRESIGN_TTL` set (e.g. `5m`, Helm `config.oci.presignTTL`; needs `YARDLOCK_BLOB_BACKEND=s3`) blob GETs answer `307` to a presigned URL of the approved object instead; off by default because every client then needs network access to the S3 endpoint.

A feed in shadow mode serves unapproved versions and only records them; see [shadow mode](../runbooks/shadow-mode.md).
