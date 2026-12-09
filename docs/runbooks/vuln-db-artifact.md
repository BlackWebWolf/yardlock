# Vulnerability DB artifact and multi-arch images

## Images

Tag builds (`image.yml`) publish `yardlock` (gateway/worker) and `yardlock-scanner` as one `linux/amd64` +
`linux/arm64` index each. Go is cross-compiled on the runner (`GOARCH=$TARGETARCH`), the scanner stage downloads
the per-arch Trivy and OSV-Scanner binaries and checks per-arch sha256 values pinned in the `Dockerfile`; nothing
runs under QEMU. The index digest and each platform manifest digest are signed (cosign keyless), and each platform
manifest carries its own SPDX SBOM attestation (a scan of the index would only describe one platform).
Deploy by index digest; arm64 nodes (for example t4g) pull the right platform automatically.

Verify:

```
cosign verify \
  --certificate-identity-regexp '^https://github.com/<org>/<repo>/\.github/workflows/image\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/<org>/<repo>@sha256:<index-digest>
```

## Vuln DB artifact

`vuln-db.yml` runs daily (03:23 UTC) and on demand, on the default branch only. It downloads the Trivy DB and the
OSV offline databases with the tool versions pinned in the `Dockerfile`, packs them as one gzip tar (`trivy/`,
`osv/`) and pushes it with `oras` to `ghcr.io/<org>/<repo>-vuln-db:<date>` as an OCI artifact
(`application/vnd.yardlock.vuln-db.v1`), then signs it by digest. The digest is in the job summary.

The scan worker needs the DB at `YARDLOCK_VULN_CACHE_DIR` (`/var/cache/yardlock/vuln`) before it starts. Pull by
digest, never by tag:

```
cosign verify \
  --certificate-identity https://github.com/<org>/<repo>/.github/workflows/vuln-db.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/<org>/<repo>-vuln-db@sha256:<digest>
oras pull -o /tmp/vuln-db ghcr.io/<org>/<repo>-vuln-db@sha256:<digest>
tar -xzf /tmp/vuln-db/vuln-db.tar.gz -C /var/cache/yardlock/vuln
```

### Helm (off by default)

```
image:
  vulnDb: {repository: ghcr.io/<org>/<repo>-vuln-db, digest: sha256:<digest>}
worker:
  vulnDbArtifact:
    enabled: true
    toolsImage: {repository: <registry>/<tools>, digest: sha256:<digest>}   # sh, tar, oras, cosign
    certificateIdentity: https://github.com/<org>/<repo>/.github/workflows/vuln-db.yml@refs/heads/main
    registryAuthSecret: ""   # dockerconfigjson Secret if the package is private
```

The init container verifies the signature, pulls by digest and unpacks into the shared volume; a failure keeps the
pod from starting. Digest updates are a chart/values change, so a fresh DB means bumping `image.vulnDb.digest` and
rolling the worker. The worker's NetworkPolicy only allows `networkPolicy.vulnDbMirrorCIDRs` egress: it must cover
the registry and the Sigstore endpoints (Fulcio/Rekor/TUF), or run the pull from an internal registry that mirrors
the artifact and its signature. `toolsImage` is not built by this repo; use a digest-pinned image you control.
