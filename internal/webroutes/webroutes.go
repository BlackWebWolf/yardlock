// Package webroutes lists the URL prefixes the UI owns, so feed names and package routes cannot shadow them.
package webroutes

import "strings"

// UI is the first path segment of every client-side route in web/src/App.tsx (checked by a test).
var UI = []string{"packages", "requests", "approvals", "dashboards", "audit", "reports", "account", "admin"}

// server are first segments the gateway itself serves.
var server = []string{"api", "auth", "v2", "assets", "healthz", "readyz", "metrics"}

// IsUI reports whether urlPath (decoded or raw) is the UI root or sits under a UI prefix.
func IsUI(urlPath string) bool {
	seg := FirstSegment(urlPath)
	if seg == "" {
		return urlPath == "/" || urlPath == ""
	}
	return contains(UI, seg)
}

// FirstSegment returns the first path element, without slashes.
func FirstSegment(urlPath string) string {
	s := strings.TrimPrefix(urlPath, "/")
	seg, _, _ := strings.Cut(s, "/")
	return seg
}

// Reserved reports whether a feed of this name would collide with a UI or gateway route.
func Reserved(name string) bool { return contains(UI, name) || contains(server, name) }

func contains(l []string, s string) bool {
	for _, v := range l {
		if v == s {
			return true
		}
	}
	return false
}
