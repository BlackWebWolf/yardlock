# Docker / OCI

Each feed is a registry at `https://<host>/<feed>/oci`; clients speak `/v2/...` below it. Registry hostnames go in the image name, like a path prefix.

## Name mapping

| Repository name at the feed registry | Upstream |
|---|---|
| `alpine:3.20` | `docker.io/library/alpine` (single-segment names get `library/`) |
| `alpine/terragrunt:1.0` | `docker.io/alpine/terragrunt` |
| `ghcr.io/org/app:v1` | `ghcr.io/org/app` (first segment with a dot or colon, or `localhost`, is a registry host) |

`index.docker.io` and `registry-1.docker.io` are treated as `docker.io`. Catalog package names are canonical (`docker.io/library/alpine`).

The registry API lives under the feed prefix (`/{feed}/oci/v2/...`), not at the host root. Plain `docker pull host/<feed>/oci/...` would request `/v2/<feed>/oci/...`, which does not match, so Docker needs one of:

- a reverse proxy or dedicated hostname that maps `/v2/` to `/<feed>/oci/v2/` (for example `prod-oci.example.com`), then `docker pull prod-oci.example.com/alpine@sha256:<digest>`;
- containerd/Kubernetes mirror config with a path override (`hosts.toml` `[host."https://yardlock.example.com/prod/oci"]` with `override_path = true`), so `alpine` and `ghcr.io/org/app` resolve through the feed.

In both cases the repository names are the "Pull" column above without the `<host>/<feed>/oci/` prefix. A native per-feed hostname in the server is planned.

## BuildKit / Dockerfile

```dockerfile
FROM prod-oci.example.com/golang:1.26-alpine@sha256:<digest> AS build
```

Always pin by digest. Approval is per digest; tags are only aliases. When a tag is moved upstream to a new digest, the old approval does not follow it: resolving the tag in a feed only succeeds if the digest it points to is approved there, otherwise the manifest request returns 404 `MANIFEST_UNKNOWN` ("manifest not approved in this feed") with `request_url` in `errors[0].detail` and `X-Yardlock-Request-URL`. Request the new digest, or keep pulling by the old digest. Tag listing (`/tags/list`) shows only tags whose digest is approved in the feed.

## Authentication

`Authorization: Bearer <ylk_ token or CI JWT>`. The Docker credential/token-service handshake is not implemented by this adapter yet (planned); use a client or proxy that can send a bearer header, or restrict the endpoint at the network level.

Status: adapter in `internal/formats/oci`; mounting in `yardlock serve` is planned. Upstream pulling for OCI is not implemented in the adapter.
