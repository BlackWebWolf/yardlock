#!/bin/sh
# Usage: release-build.sh <version> <outdir>
# Cross-compiles ./cmd/yardlock for every release platform and packages it as the release archives
# (.github/workflows/release.yml, make release-local). <version> is the tag (v0.3.0); it is stamped into the binary
# (yardlock version) and, without the leading v, names the archives: yardlock_0.3.0_linux_amd64.tar.gz, zip for
# windows, each holding the binary, LICENSE and README.md. Also writes <outdir>/SHA256SUMS over the archives and keeps
# the bare binaries in <outdir>/bin/<os>_<arch>/ (they are attested too). <outdir> must not exist or be empty.
set -eu

version=${1:?usage: release-build.sh <version> <outdir>}
out=${2:?usage: release-build.sh <version> <outdir>}
platforms=${RELEASE_PLATFORMS:-"linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64"}

case "$version" in
  *[!A-Za-z0-9._+-]*) echo "release-build: invalid version '$version'" >&2; exit 2 ;;
esac
if [ -d "$out" ] && [ -n "$(ls -A "$out")" ]; then
  echo "release-build: $out is not empty" >&2
  exit 1
fi

root=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$out"
out=$(cd "$out" && pwd)
v=${version#v}
# macOS tar would otherwise add AppleDouble (._*) entries for extended attributes.
COPYFILE_DISABLE=1
export COPYFILE_DISABLE

for p in $platforms; do
  os=${p%/*}
  arch=${p#*/}
  ext=
  [ "$os" = windows ] && ext=.exe
  bindir="$out/bin/${os}_${arch}"
  mkdir -p "$bindir"
  echo "building $os/$arch" >&2
  (cd "$root" && CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath \
    -ldflags "-s -w -X main.version=$version" -o "$bindir/yardlock$ext" ./cmd/yardlock)

  stage=$(mktemp -d)
  cp "$bindir/yardlock$ext" "$root/LICENSE" "$root/README.md" "$stage/"
  name="yardlock_${v}_${os}_${arch}"
  if [ "$os" = windows ]; then
    (cd "$stage" && zip -q -X "$out/$name.zip" "yardlock$ext" LICENSE README.md)
  else
    (cd "$stage" && tar -czf "$out/$name.tar.gz" yardlock LICENSE README.md)
  fi
  rm -rf "$stage"
done

cd "$out"
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum yardlock_* > SHA256SUMS
else
  shasum -a 256 yardlock_* > SHA256SUMS
fi
cat SHA256SUMS
