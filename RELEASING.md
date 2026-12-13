# Releasing

For maintainers. A release is a `v*` tag on `main`; workflows do the rest.

1. Move the entries under **Unreleased** in [CHANGELOG.md](CHANGELOG.md) into a new `## [X.Y.Z] - YYYY-MM-DD`
   section, add its compare link at the bottom (`[X.Y.Z]: .../compare/vPREV...vX.Y.Z`), and update the version in the CI examples
   (`YARDLOCK_CLI_VERSION` in `examples/ci/`) and the install example in `docs/cli.md`. Set `version` and
   `appVersion` in `deploy/helm/yardlock/Chart.yaml` to `X.Y.Z` (no `v`): the chart's default image tag is
   `v<appVersion>`, and the `release` workflow fails when they do not match the tag.
2. Check locally: `make ci-local`, `make ui-build ui-test`, and `make release-local` (builds every CLI archive
   into `dist/`; the release-notes test fails if the changelog section is missing).
3. Commit, then tag and push: `git tag -a vX.Y.Z -m vX.Y.Z && git push origin main vX.Y.Z`.
4. The tag starts two workflows:
   - `image`: multi-arch gateway, scanner and test-IdP images at `ghcr.io/blackwebwolf/yardlock*`, signed with
     cosign, with SBOM attestations.
   - `release`: CLI archives for Linux, macOS and Windows with `SHA256SUMS` and build provenance, published as
     the GitHub release with that version's changelog section as notes.
5. Check the release page, then try it from a clean clone: `make try` uses the newest tag's images.

Tags with a `-` (for example `v0.5.0-rc.1`) are published as prereleases. Re-running the `release` workflow for a
tag replaces its assets and notes.
