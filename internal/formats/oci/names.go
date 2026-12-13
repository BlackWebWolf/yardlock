package oci

import (
	"regexp"
	"strings"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

const defaultRegistry = "docker.io"

var (
	segmentRe = regexp.MustCompile(`^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*$`)
	hostRe    = regexp.MustCompile(`^[a-z0-9]+(?:[.-][a-z0-9]+)*(?::[0-9]+)?$`)
	tagRe     = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)
)

// canonicalName maps a client repository name to the catalog package name. The
// first path element is an upstream registry host when it contains a dot or a
// colon, or is "localhost" ("ghcr.io/org/app"); otherwise the repository lives
// on Docker Hub, and a single-element name gets the "library/" namespace
// ("alpine" -> "docker.io/library/alpine").
func canonicalName(name string) (string, bool) {
	parts := strings.Split(name, "/")
	host := ""
	if first := parts[0]; strings.ContainsAny(first, ".:") || first == "localhost" {
		host, parts = first, parts[1:]
		if !hostRe.MatchString(host) {
			return "", false
		}
		if host == "index.docker.io" || host == "registry-1.docker.io" {
			host = defaultRegistry
		}
	}
	if host == "" || host == defaultRegistry {
		host = defaultRegistry
		if len(parts) == 1 {
			parts = []string{"library", parts[0]}
		}
	}
	if len(parts) == 0 {
		return "", false
	}
	for _, p := range parts {
		if !segmentRe.MatchString(p) {
			return "", false
		}
	}
	return host + "/" + strings.Join(parts, "/"), true
}

// clientName is the inverse of canonicalName: Docker Hub repositories drop the host.
func clientName(canonical string) string {
	return strings.TrimPrefix(canonical, defaultRegistry+"/")
}

func ociRef(canonical string) core.PackageRef {
	return core.PackageRef{Format: core.FormatOCI, Name: canonical}
}
