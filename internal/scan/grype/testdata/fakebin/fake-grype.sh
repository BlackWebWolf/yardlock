#!/bin/sh
# Prints the recorded output matching the scan target (last argument).
for a; do last=$a; done
case "$last" in
  oci-dir:*) exec cat "${0%/*}/../grype_oci_eol.json" ;;
  *) exec cat "${0%/*}/../grype_npm_critical.json" ;;
esac
