package lockfile

import (
	"bytes"
	"errors"
	"io"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

var (
	varRe    = regexp.MustCompile(`\$(?:\{([A-Za-z_][A-Za-z0-9_]*)(?:(:?[-+])([^}]*))?\}|([A-Za-z_][A-Za-z0-9_]*))`)
	digestRe = regexp.MustCompile(`^[a-z0-9]+:[a-f0-9]{32,}$`)
)

// substitute expands $VAR, ${VAR}, ${VAR:-def}, ${VAR-def} and ${VAR:+alt}; ok is false when a variable is unresolvable.
func substitute(s string, vars map[string]string) (string, bool) {
	ok := true
	out := varRe.ReplaceAllStringFunc(s, func(m string) string {
		g := varRe.FindStringSubmatch(m)
		name := g[1] + g[4]
		val, set := vars[name]
		switch g[2] {
		case ":-", "-":
			if !set || (g[2] == ":-" && val == "") {
				return g[3]
			}
		case ":+", "+":
			if set && val != "" {
				return g[3]
			}
			return ""
		}
		if !set {
			ok = false
		}
		return val
	})
	return out, ok
}

// imageItem parses an image reference into an OCI item; tags yield a warning.
func imageItem(ref string) (Item, []Warning, error) {
	ref = strings.TrimSpace(ref)
	name, digest, _ := strings.Cut(ref, "@")
	tag := ""
	if i := strings.LastIndex(name, ":"); i >= 0 && !strings.Contains(name[i:], "/") {
		name, tag = name[:i], name[i+1:]
	}
	canon, ok := canonicalImage(name)
	if !ok {
		return Item{}, nil, invalid("bad image name %q", ref)
	}
	it := Item{Format: core.FormatOCI, Package: canon}
	switch {
	case digest != "":
		if !digestRe.MatchString(digest) {
			return Item{}, nil, invalid("bad digest in %q", ref)
		}
		it.Version, it.Integrity = digest, digest
		return it, nil, nil
	case tag == "":
		it.Version = "latest"
		return it, []Warning{{ref, "no tag or digest, using latest; the digest must be resolved server-side"}}, nil
	}
	it.Version = tag
	return it, []Warning{{ref, "tag without digest; the digest must be resolved server-side"}}, nil
}

func canonicalImage(name string) (string, bool) {
	if name == "" {
		return "", false
	}
	parts := strings.Split(strings.ToLower(name), "/")
	host := "docker.io"
	if first := parts[0]; len(parts) > 1 && (strings.ContainsAny(first, ".:") || first == "localhost") {
		host, parts = first, parts[1:]
		if host == "index.docker.io" || host == "registry-1.docker.io" {
			host = "docker.io"
		}
	}
	if host == "docker.io" && len(parts) == 1 {
		parts = []string{"library", parts[0]}
	}
	for _, p := range parts {
		if p == "" || strings.ContainsAny(p, " \t$") {
			return "", false
		}
	}
	return host + "/" + strings.Join(parts, "/"), true
}

// UpstreamImage maps an image name to its upstream catalog name. Docker Hub short names are expanded
// ("node" -> "docker.io/library/node"), and a name pulled through Yardlock itself loses the Yardlock host
// and, when isFeed accepts the next element (nil accepts any), the feed: "<own host>/<feed>/<repository>".
// A name that does not parse is returned unchanged for the server to refuse.
func UpstreamImage(name string, ownHosts []string, isFeed func(string) bool) string {
	n := strings.ToLower(strings.TrimSpace(name))
	for _, h := range ownHosts {
		h = strings.ToLower(h)
		rest, ok := strings.CutPrefix(n, h+"/")
		if h == "" || !ok {
			continue
		}
		if feed, repo, ok := strings.Cut(rest, "/"); ok && (isFeed == nil || isFeed(feed)) {
			rest = repo
		}
		n = rest
		break
	}
	if canon, ok := canonicalImage(n); ok {
		return canon
	}
	return name
}

// StripOwnRegistry applies UpstreamImage to the OCI items.
func StripOwnRegistry(items []Item, ownHosts []string, isFeed func(string) bool) []Item {
	for i := range items {
		if items[i].Format == core.FormatOCI {
			items[i].Package = UpstreamImage(items[i].Package, ownHosts, isFeed)
		}
	}
	return dedupe(items)
}

func logicalLines(data []byte) []string {
	var out []string
	var cur strings.Builder
	flush := func() {
		if s := strings.TrimSpace(cur.String()); s != "" {
			out = append(out, s)
		}
		cur.Reset()
	}
	for line := range strings.SplitSeq(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "#") {
			continue
		}
		if strings.HasSuffix(t, "\\") {
			cur.WriteString(strings.TrimSuffix(t, "\\") + " ")
			continue
		}
		cur.WriteString(t)
		flush()
	}
	flush()
	return out
}

func parseDockerfile(data []byte) ([]Item, []Warning, error) {
	var (
		items  []Item
		warns  []Warning
		stages = map[string]bool{}
		global = map[string]string{}
		local  map[string]string
	)
	for _, line := range logicalLines(data) {
		kw, rest, _ := strings.Cut(line, " ")
		rest = strings.TrimSpace(rest)
		switch strings.ToUpper(kw) {
		case "ARG":
			vars := global
			if local != nil {
				vars = local
			}
			for _, a := range strings.Fields(rest) {
				k, v, has := strings.Cut(a, "=")
				switch {
				case has:
					v = strings.Trim(v, `"'`)
					if sv, ok := substitute(v, vars); ok {
						v = sv
					}
					vars[k] = v
				case local != nil:
					if gv, ok := global[k]; ok {
						vars[k] = gv
					}
				}
			}
		case "FROM":
			local = map[string]string{}
			var fields []string
			for _, f := range strings.Fields(rest) {
				if !strings.HasPrefix(f, "--") {
					fields = append(fields, f)
				}
			}
			stage := ""
			switch {
			case len(fields) == 1:
			case len(fields) == 3 && strings.EqualFold(fields[1], "AS"):
				stage = strings.ToLower(fields[2])
			default:
				return nil, nil, invalid("malformed FROM %q", line)
			}
			img, ok := substitute(fields[0], global)
			switch {
			case !ok || img == "":
				warns = append(warns, Warning{fields[0], "image reference uses an unresolvable ARG; skipped"})
			case strings.EqualFold(img, "scratch") || stages[strings.ToLower(img)]:
			default:
				it, w, err := imageItem(img)
				if err != nil {
					return nil, nil, err
				}
				items, warns = append(items, it), append(warns, w...)
			}
			if stage != "" {
				stages[stage] = true
			}
		}
	}
	return items, warns, nil
}

func parseImageYAML(data []byte) ([]Item, []Warning, error) {
	var (
		items []Item
		warns []Warning
		err   error
	)
	dec := yaml.NewDecoder(bytes.NewReader(data))
	for {
		var doc any
		if e := dec.Decode(&doc); errors.Is(e, io.EOF) {
			break
		} else if e != nil {
			return nil, nil, invalid("yaml: %v", e)
		}
		walkImages(doc, 0, func(img string) {
			if err != nil {
				return
			}
			s, ok := substitute(img, nil)
			if !ok || s == "" {
				warns = append(warns, Warning{img, "image reference uses an unresolvable variable; skipped"})
				return
			}
			it, w, e := imageItem(s)
			if e != nil {
				err = e
				return
			}
			items, warns = append(items, it), append(warns, w...)
		})
		if err != nil {
			return nil, nil, err
		}
	}
	return items, warns, nil
}

func walkImages(n any, depth int, fn func(string)) {
	if depth > 200 {
		return
	}
	switch v := n.(type) {
	case map[string]any:
		for _, k := range sortedKeys(v) {
			if s, ok := v[k].(string); ok && k == "image" {
				fn(s)
				continue
			}
			walkImages(v[k], depth+1, fn)
		}
	case []any:
		for _, e := range v {
			walkImages(e, depth+1, fn)
		}
	}
}
