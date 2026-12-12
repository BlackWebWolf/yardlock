# Vulnerability DB artifact and multi-arch images

## Images

Tag builds (`image.yml`) publish `yardlock` (gateway/worker) and `yardlock-scanner` as one `linux/amd64` +
`linux/arm64` index each. Go is cross-compiled on the runner (`GOARCH=$TARGETARCH`), the scanner stage downloads
the per-arch Trivy and OSV-Scanner binaries and verifies sha256 pins plus upstream signatures (`hack/fetch-tools.sh`, see tool-provenance.md); nothing
runs under QEMU. The index digest and each platform manifest digest are signed (cosign keyless), and each platform
manifest carries its own SPDX SBOM attestation (a scan of the index would only describe one platform).
Deploy by index digest; arm64 nodes (for example t4g) pull the right platform automatically.

Verify with cosign 3.x. Signing uses cosign 3 defaults: signatures and SBOM attestations are Sigstore bundles
stored as OCI referrers, which cosign 2.x does not look for by default. The same applies to the vuln-db artifact below.

```
cosign verify \
  --certificate-identity-regexp '^https://github.com/<org>/<repo>/\.github/workflows/image\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/<org>/<repo>@sha256:<index-digest>
```

## Vuln DB artifact

`vuln-db.yml` runs daily (03:23 UTC) and on demand, on the default branch only. It downloads the Trivy DB and the
OSV offline databases with the tool versions pinned in `hack/tools.env`, packs them as one gzip tar (`trivy/`,
`osv/`, plus `NOTICE` and `SOURCES`) and pushes it with `oras` to `ghcr.io/<org>/<repo>-vuln-db:<date>` as an OCI artifact
(`application/vnd.yardlock.vuln-db.v1`), then signs it by digest. The digest is in the job summary.

The Trivy DB is pulled by digest: the job resolves `ghcr.io/aquasecurity/trivy-db:2` once, downloads
`trivy-db@sha256:...`, and records that digest in `SOURCES` and the `io.yardlock.vuln-db.trivy-db` annotation. Upstream
signs neither trivy-db nor trivy-java-db (no cosign signature, no referrers; checked 2026-12-09), so the digest is a
record, not a verification. The Java DB (about 1 GB) is not part of the artifact. `NOTICE` carries the CC-BY-4.0
attribution for the advisory sources (`deploy/vuln-db/NOTICE`). The grype database is not in the artifact: a cluster
that runs the `grype` check gets it from the `vuln-db-update` job (`yardlock vuln-db update`, about 3.5 GB).

The package must be private (the artifact repackages third-party data under attribution terms, and its contents
are internal). Visibility is a GHCR package setting that a workflow cannot set: after the first push, set it to
private in the package settings. The `Assert package is private` step fails the run if an anonymous pull of the
manifest succeeds, before the artifact is signed.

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
    toolsImage: {repository: <registry>/<tools>, digest: sha256:<digest>}   # sh, tar, oras, cosign 3.x
    certificateIdentity: https://github.com/<org>/<repo>/.github/workflows/vuln-db.yml@refs/heads/main
    registryAuthSecret: ""   # dockerconfigjson Secret; the package is private, so set it
```

The init container verifies the signature, pulls by digest and unpacks into the shared volume; a failure keeps the
pod from starting. Digest updates are a chart/values change, so a fresh DB means bumping `image.vulnDb.digest` and
rolling the worker. The worker's NetworkPolicy only allows `networkPolicy.vulnDbMirrorCIDRs` egress: it must cover
the registry and the Sigstore endpoints (Fulcio/Rekor/TUF), or run the pull from an internal registry that mirrors
the artifact and its signature. `toolsImage` is not built by this repo; use a digest-pinned image you control.
