#!/bin/sh
# Tests hack/release-notes.sh (make test-release-notes; also run by .github/workflows/release.yml).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail=0

cat > "$work/CHANGELOG.md" <<'EOF'
# Changelog

## [Unreleased]

- not yet

## [1.2.0] - 2026-12-13

### Added

- one
  continued

- two

## [1.1.10] - 2026-12-12

- ten

## [1.1.1] - 2026-12-11

- eleven

## [1.0.0] - 2026-12-01

## [0.9.0] - 2026-11-01

- last

[1.2.0]: https://example.com/compare/v1.1.10...v1.2.0
EOF

expect() { # name want args...
  name=$1 want=$2
  shift 2
  got=$(sh "$here/release-notes.sh" "$@" 2>/dev/null) || got="<exit $?>"
  if [ "$got" != "$want" ]; then
    printf 'FAIL %s\n--- want\n%s\n--- got\n%s\n' "$name" "$want" "$got" >&2
    fail=1
  fi
}

expect "middle section, blank lines kept inside" "### Added

- one
  continued

- two" v1.2.0 "$work/CHANGELOG.md"
expect "without v" "- ten" 1.1.10 "$work/CHANGELOG.md"
expect "no prefix match (1.1.1 vs 1.1.10)" "- eleven" v1.1.1 "$work/CHANGELOG.md"
expect "last section stops at link references" "- last" v0.9.0 "$work/CHANGELOG.md"
expect "empty section fails" "<exit 1>" v1.0.0 "$work/CHANGELOG.md"
expect "missing section fails" "<exit 1>" v9.9.9 "$work/CHANGELOG.md"
expect "dots are literal" "<exit 1>" v1x2x0 "$work/CHANGELOG.md"

# The real changelog: the newest release has notes.
latest=$(sed -n 's/^## \[\([0-9][^]]*\)\].*/\1/p' "$here/../CHANGELOG.md" | head -n 1)
if ! sh "$here/release-notes.sh" "v$latest" "$here/../CHANGELOG.md" >/dev/null; then
  echo "FAIL CHANGELOG.md: no notes for $latest" >&2
  fail=1
fi

[ "$fail" = 0 ] && echo "release-notes: ok"
exit "$fail"
