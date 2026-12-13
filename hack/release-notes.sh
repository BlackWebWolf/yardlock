#!/bin/sh
# Usage: release-notes.sh <version> [changelog]
# Prints the body of the "## [X.Y.Z]" section of the changelog (default CHANGELOG.md): everything after the heading
# up to the next "## " heading or the link references at the end, with leading and trailing blank lines dropped.
# <version> may carry a leading v (the tag). Fails when the section is missing or empty, so a tag without release
# notes does not publish a release.
set -eu

version=${1:?usage: release-notes.sh <version> [changelog]}
file=${2:-CHANGELOG.md}
v=${version#v}

notes=$(awk -v v="$v" '
  /^## / {
    if (found) exit
    h = $0
    sub(/^## +\[/, "", h)
    sub(/\].*$/, "", h)
    if (substr($0, 1, 4) == "## [" && h == v) { found = 1; next }
  }
  found && /^\[[^]]+\]: / { exit }
  found { print }
' "$file" | awk '
  NF { started = 1; for (i = 0; i < blank; i++) print ""; blank = 0; print; next }
  started { blank++ }
')

if [ -z "$notes" ]; then
  echo "release-notes: no \"## [$v]\" section with content in $file" >&2
  exit 1
fi
printf '%s\n' "$notes"
