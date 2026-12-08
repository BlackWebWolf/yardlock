package npm

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"strings"

	"github.com/Masterminds/semver/v3"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

type obj = map[string]json.RawMessage

// TarballURL is Yardlock's tarball route for one version of name in feed.
func TarballURL(baseURL, feed, name, version string) string {
	file := path.Base(name) + "-" + version + ".tgz"
	return strings.TrimRight(baseURL, "/") + "/" + url.PathEscape(feed) + "/npm/" + name + "/-/" + file
}

// Filter keeps only the approved versions of a full upstream packument and
// points every dist.tarball at Yardlock. Unknown fields pass through untouched.
func Filter(baseURL, feed, name string, upstream []byte, approved []core.Version) ([]byte, error) {
	var doc obj
	if err := json.Unmarshal(upstream, &doc); err != nil {
		return nil, fmt.Errorf("%w: packument: %v", core.ErrUpstream, err)
	}
	var versions obj
	if err := json.Unmarshal(doc["versions"], &versions); err != nil {
		return nil, fmt.Errorf("%w: packument versions: %v", core.ErrUpstream, err)
	}
	keep := make(map[string]bool, len(approved))
	for _, v := range approved {
		keep[v.Name] = true
	}
	kept := obj{}
	for v, raw := range versions {
		if !keep[v] {
			continue
		}
		out, err := rewriteTarball(raw, TarballURL(baseURL, feed, name, v))
		if err != nil {
			return nil, err
		}
		kept[v] = out
	}
	if err := put(doc, "versions", kept); err != nil {
		return nil, err
	}

	if raw, ok := doc["time"]; ok {
		var times obj
		if err := json.Unmarshal(raw, &times); err == nil {
			ft := obj{}
			for k, v := range times {
				if _, isVersion := versions[k]; !isVersion || keep[k] {
					ft[k] = v
				}
			}
			if err := put(doc, "time", ft); err != nil {
				return nil, err
			}
		}
	}

	var tags map[string]string
	if raw, ok := doc["dist-tags"]; ok {
		_ = json.Unmarshal(raw, &tags)
	}
	ft := map[string]string{}
	for tag, v := range tags {
		if _, ok := kept[v]; ok {
			ft[tag] = v
		}
	}
	if _, ok := ft["latest"]; !ok {
		if best := highest(kept); best != "" {
			ft["latest"] = best
		}
	}
	if err := put(doc, "dist-tags", ft); err != nil {
		return nil, err
	}
	return json.Marshal(doc)
}

func put(doc obj, key string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	doc[key] = b
	return nil
}

func rewriteTarball(raw json.RawMessage, tarball string) (json.RawMessage, error) {
	var v obj
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, fmt.Errorf("%w: packument version: %v", core.ErrUpstream, err)
	}
	var dist obj
	if err := json.Unmarshal(v["dist"], &dist); err != nil || dist == nil {
		return raw, nil
	}
	if err := put(dist, "tarball", tarball); err != nil {
		return nil, err
	}
	if err := put(v, "dist", dist); err != nil {
		return nil, err
	}
	return json.Marshal(v)
}

// highest picks the greatest stable version, or the greatest pre-release when only those exist.
func highest[V any](versions map[string]V) string {
	var bestStable, bestPre *semver.Version
	var nameStable, namePre string
	for name := range versions {
		v, err := semver.NewVersion(name)
		if err != nil {
			continue
		}
		if v.Prerelease() == "" {
			if bestStable == nil || v.GreaterThan(bestStable) {
				bestStable, nameStable = v, name
			}
		} else if bestPre == nil || v.GreaterThan(bestPre) {
			bestPre, namePre = v, name
		}
	}
	if bestStable != nil {
		return nameStable
	}
	return namePre
}

var abbreviatedFields = []string{
	"name", "version", "dependencies", "optionalDependencies", "peerDependencies", "peerDependenciesMeta",
	"bundleDependencies", "bundledDependencies", "bin", "directories", "dist", "engines", "cpu", "os", "libc",
	"deprecated", "hasInstallScript", "_hasShrinkwrap", "funding",
}

// Abbreviate converts a filtered full packument to the install-v1 shape.
func Abbreviate(full []byte) ([]byte, error) {
	var doc obj
	if err := json.Unmarshal(full, &doc); err != nil {
		return nil, err
	}
	var versions obj
	if err := json.Unmarshal(doc["versions"], &versions); err != nil {
		return nil, err
	}
	outVersions := obj{}
	for k, raw := range versions {
		var v obj
		if err := json.Unmarshal(raw, &v); err != nil {
			return nil, err
		}
		slim := obj{}
		for _, f := range abbreviatedFields {
			if val, ok := v[f]; ok {
				slim[f] = val
			}
		}
		b, err := json.Marshal(slim)
		if err != nil {
			return nil, err
		}
		outVersions[k] = b
	}
	out := obj{"dist-tags": doc["dist-tags"], "name": doc["name"]}
	if err := put(out, "versions", outVersions); err != nil {
		return nil, err
	}
	var times obj
	if err := json.Unmarshal(doc["time"], &times); err == nil {
		if m, ok := times["modified"]; ok {
			out["modified"] = m
		}
	}
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(out); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}
