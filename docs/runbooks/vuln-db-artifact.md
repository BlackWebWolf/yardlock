# Vulnerability databases: building your own artifact

The vulnerability checks (Trivy, OSV-Scanner) scan offline, so the scan worker needs their databases before it
starts. There are three ways to get them there; [kubernetes.md](../deploy/kubernetes.md) compares them. The simplest
is `vulnDbUpdate.enabled: true`, which downloads them inside the cluster every day.

This page is for the second way: a **signed OCI artifact you build and host yourself**, for clusters that may not
reach the database hosts. Yardlock does not publish one. The artifact repackages third-party advisory data under
its own licence terms, so each organisation builds and keeps its copy.

## Build it

The repository ships the workflow that builds it, `.github/workflows/vuln-db.yml`. It runs only where you turn it on.

1. Fork the Yardlock repository into your organisation, or copy `.github/workflows/vuln-db.yml`,
   `hack/fetch-tools.sh`, `hack/lib.sh`, `hack/tools.env` and `deploy/vuln-db/NOTICE` into a repository of your own,
   at the same paths.
2. In that repository, set the Actions variable `YARDLOCK_VULN_DB_PUBLISH` to `true` (Settings → Secrets and
   variables → Actions → Variables).
3. Run the `vuln-db` workflow once by hand (Actions → vuln-db → Run workflow). It then runs daily at 03:23 UTC.
4. After the first run, open the new package `<repository>-vuln-db` in your organisation's packages and set its
   visibility to **private**. A workflow cannot set this. Until you do, the run stops at its `Assert package is
   private` step, before signing.
5. Take the digest from the run's job summary.

Each run downloads the Trivy DB and the OSV offline databases with the tool versions pinned in `hack/tools.env`,
packs them into one gzip tar (`trivy/`, `osv/`, plus `NOTICE` and `SOURCES`), pushes it with `oras` to
`ghcr.io/<org>/<repo>-vuln-db:<date>` as an OCI artifact (`application/vnd.yardlock.vuln-db.v1`), and signs it by
digest with cosign keyless signing.

Good to know:
- The Trivy DB is pulled by digest, and that digest is recorded in `SOURCES` and in the
  `io.yardlock.vuln-db.trivy-db` annotation. Upstream does not sign it, so the digest is a record, not a
  verification.
- The Trivy Java DB (about 1 GB) and the grype database are not included. To run the `grype` check, use the
  in-cluster refresh (`vulnDbUpdate.enabled`) instead.
- `NOTICE` carries the CC-BY-4.0 attribution for the advisory sources. Keep it with the artifact.
- When you update Yardlock, update the copied `hack/` files too, so the tool versions match the scanner image.

## Check it

Pull by digest, never by tag:

```
cosign verify \
  --certificate-identity https://github.com/<org>/<repo>/.github/workflows/vuln-db.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/<org>/<repo>-vuln-db@sha256:<digest>
oras pull -o /tmp/vuln-db ghcr.io/<org>/<repo>-vuln-db@sha256:<digest>
tar -xzf /tmp/vuln-db/vuln-db.tar.gz -C /var/cache/yardlock/vuln
```

The scan worker reads the databases from `YARDLOCK_VULN_CACHE_DIR` (`/var/cache/yardlock/vuln`).

## Use it in the chart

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

To refresh, bump `image.vulnDb.digest` to the newest run's digest and roll the worker. Automate it in the same
place you update other image digests.
