# Docker / OCI

Yardlock serves one registry at the host root (`https://<host>/v2/`). The feed is the first element of the repository name:

```sh
docker login yardlock.example.com            # username: anything, password: ylk_ API token or CI job JWT
docker pull yardlock.example.com/prod/library/alpine:3.20
```

The API token is your personal one ([getting a token](../cli.md#getting-a-token)).

Docker, containerd and BuildKit always request `/v2/...` at the registry host, so no per-feed hostname or proxy is needed.
`yardlock setup docker --feed prod` prints the login for your server, and `yardlock setup containerd` the node
`hosts.toml` below (`--ca <file>` adds the CA steps for a server whose CA is not publicly trusted).

## Name mapping

The name is `<feed>/<repository>`; the repository part maps to the upstream:

| Pull | Upstream |
|---|---|
| `<host>/prod/alpine:3.20` | `docker.io/library/alpine` (single-segment names get `library/`) |
| `<host>/prod/library/alpine:3.20` | `docker.io/library/alpine` |
| `<host>/prod/alpine/terragrunt:1.0` | `docker.io/alpine/terragrunt` |
| `<host>/prod/ghcr.io/org/app:v1` | `ghcr.io/org/app` (first segment with a dot or colon, or `localhost`, is a registry host) |

`index.docker.io` and `registry-1.docker.io` are treated as `docker.io`. An unknown feed answers `NAME_UNKNOWN` unless a default feed is set (see below). `GET /v2/_catalog` lists the `<feed>/<repository>` names that have approved images.

Yardlock only pulls from `docker.io`, `ghcr.io`, `quay.io`, `registry.k8s.io`, `gcr.io`, `public.ecr.aws`, `mcr.microsoft.com` and the hosts named in `YARDLOCK_OCI_ENDPOINTS` (add `registry.corp.example=registry.corp.example` to admit a private registry). Image names are client input; other hosts are refused so a name cannot point the gateway at internal addresses.

Public registries outside that list need an entry too. Recent Kyverno charts default to `reg.kyverno.io`:

```sh
YARDLOCK_OCI_ENDPOINTS=reg.kyverno.io=reg.kyverno.io
```

Pods then pull `<host>/<feed>/reg.kyverno.io/kyverno/kyverno:<tag>`. The default registries stay allowed next to the
entries. The same Kyverno images are published as `ghcr.io/kyverno/*`, which needs no setting: pointing the chart's
image registry values at `ghcr.io` works too.

## Registry mirror (default feed)

A Docker `registry-mirrors` entry or a containerd mirror sends Docker Hub names without a feed (`/v2/library/alpine/...`).
Set `YARDLOCK_OCI_DEFAULT_FEED=prod` (Helm `config.oci.defaultFeed`) and Yardlock serves every name whose first element
is not a feed from that feed, as a Docker Hub name: `library/alpine` and `alpine` both map to `docker.io/library/alpine`.

- A feed name always wins: `/v2/staging/alpine/...` is `docker.io/library/alpine` in `staging`, never `staging/alpine`
  from Docker Hub. A Docker Hub namespace named like one of your feeds can only be pulled with an explicit feed prefix
  (`<host>/prod/<namespace>/<image>`).
- Without the setting nothing changes: an unknown first element answers `NAME_UNKNOWN`.
- The server refuses to start when the setting names a feed that does not exist.
- The default feed's mode applies: in shadow it serves and records would-block, in enforce it refuses and records the
  pull in `/stats/blocked` like any other blocked pull.

Docker daemon (`/etc/docker/daemon.json`, then restart dockerd):

```json
{
  "registry-mirrors": ["https://yardlock.example.com"]
}
```

The daemon uses mirrors only for Docker Hub images, and it silently falls back to Docker Hub when the mirror refuses an
image. A blocked image is therefore still recorded in Yardlock but pulled from Docker Hub unless egress to Docker Hub
is blocked. For enforcement, block `registry-1.docker.io` at the network or use explicit `<host>/<feed>/` names.
dockerd does not send the `docker login` credentials of the mirror host to the mirror, so a mirror setup in practice
needs anonymous pull for the hosts' networks: `YARDLOCK_OCI_ANONYMOUS_PULL_CIDRS` (with
`YARDLOCK_OCI_ANONYMOUS_PULL_FEEDS`), or `YARDLOCK_OCI_ANONYMOUS_PULL=true` on a network-restricted gateway; see
[securing your environment](../securing-your-environment.md#3-kubernetes-nodes-and-admission).

containerd (`/etc/containerd/certs.d/docker.io/hosts.toml`; with `config_path = "/etc/containerd/certs.d"` set for the
CRI registry plugin):

```toml
server = "https://registry-1.docker.io"

[host."https://yardlock.example.com"]
  capabilities = ["pull", "resolve"]
```

containerd also falls back to `server` when the mirror refuses an image; the same egress advice applies. Credentials
for the mirror host come from the CRI registry auth config, or use anonymous pull as with dockerd.

## BuildKit / Dockerfile

```dockerfile
FROM yardlock.example.com/prod/golang:1.26-alpine@sha256:<digest> AS build
```

Request the images of a Dockerfile with `yardlock request Dockerfile --feed prod --reason ...`. A `FROM` that already
names Yardlock (`FROM ${REGISTRY}/${FEED}/node@sha256:...` with `REGISTRY` the Yardlock host) is mapped back to the
upstream name with the rules above: the Yardlock host and the feed are dropped. The Yardlock host is the server's
public URL host or the host the request was sent to (the CLI's `--url` host). A single image is requested with
`yardlock request pkg oci node 22-alpine ...`: the name is mapped the same way (`docker.io/library/node`) and a tag is
resolved to the digest it points to upstream; the approval is for that digest.

Always pin by digest. Approval is per digest; tags are only aliases. When a tag is moved upstream to a new digest, the old approval does not follow it: resolving the tag in a feed only succeeds if the digest it points to is approved there, otherwise the manifest request returns 404 `MANIFEST_UNKNOWN` ("manifest not approved in this feed") with the request URL appended to `errors[0].message` (so `docker pull` and `crane` print it), in `errors[0].detail.request_url` and in `X-Yardlock-Request-URL`. Request the new digest, or keep pulling by the old digest. Tag listing (`/tags/list`) shows only tags whose digest is approved in the feed.

## Authentication

The registry uses the Docker token flow:

1. An unauthenticated `GET /v2/` or resource request answers `401` with `WWW-Authenticate: Bearer realm="https://<host>/v2/token",service="yardlock"` (plus `scope="repository:<feed>/<repo>:pull"` on resources).
2. The client calls `GET /v2/token` with HTTP Basic. The password is a `ylk_` API token or a CI job JWT; the username is ignored.
3. Yardlock returns a signed bearer token valid for 5 minutes, scoped to pull on the requested repositories. The client sends it as `Authorization: Bearer ...`.

A pull without credentials (a node or a Docker Hub mirror with no login for the Yardlock host, e.g.
`docker.io/library/nginx` through a containerd mirror without a default feed) keeps the `401` and the challenge, and
the body's `errors[0].message` names the convention: images are `<host>/<feed>/<repository>` and need a token
(`docker login <host>`, or an `imagePullSecret` in Kubernetes). The token endpoint answers a request without
credentials the same way (`anonymous pull is disabled`); wrong credentials still answer `invalid credentials`.

`docker login` does this transparently; in CI pass the job JWT as the password (`docker login -u ci --password-stdin yardlock.example.com`; [CI pipelines](ci.md) has GitLab and GitHub setups). Push scopes are always refused (the registry is read-only). Anonymous pull is off by default and can be enabled in the server config.

Status: mounted by `yardlock serve` at `/v2/`. The server refuses to start without `YARDLOCK_OCI_TOKEN_KEY` (base64, at least 32 bytes) unless `YARDLOCK_OCI_ANONYMOUS_PULL=true`. Upstream mirrors: `YARDLOCK_OCI_ENDPOINTS=docker.io=mirror.internal:5000`; credentials: `YARDLOCK_OCI_<HOST>_USERNAME`/`_PASSWORD`.

Layers stream through the gateway by default, with `Range` support. `YARDLOCK_REQUEST_TIMEOUT` (default 60s) bounds API and manifest requests; a blob download is cut only when no bytes flow for that long, so large layers on slow links complete. With `YARDLOCK_OCI_PRESIGN_TTL` set (e.g. `5m`, Helm `config.oci.presignTTL`; needs `YARDLOCK_BLOB_BACKEND=s3`) blob GETs answer `307` to a presigned URL of the approved object instead; off by default because every client then needs network access to the S3 endpoint.

A feed in shadow mode serves unapproved versions and only records them; see [shadow mode](../runbooks/shadow-mode.md).
