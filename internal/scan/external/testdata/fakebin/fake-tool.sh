#!/bin/sh
# Prints the recorded grype output for the -o format it was asked for.
case "$*" in
  *cyclonedx-json*) exec cat "${0%/*}/../grype_npm.cdx.json" ;;
  *sarif*) exec cat "${0%/*}/../grype_npm.sarif" ;;
  *) exec cat "${0%/*}/../osv_npm.json" ;;
esac
