// Package eol flags end-of-life language runtimes in official images from a pinned endoflife.date table
// (data.json: source URL and retrieval date inside). It is offline; refresh the table by hand.
package eol

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

//go:embed data.json
var raw []byte

type table struct {
	Source    string `json:"source"`
	Retrieved string `json:"retrieved"`
	Products  map[string]struct {
		EndOfLifeDate string            `json:"endoflife_date"`
		EOL           map[string]string `json:"eol"`
	} `json:"products"`
}

var data = func() table {
	var t table
	if err := json.Unmarshal(raw, &t); err != nil {
		panic(fmt.Sprintf("eol: data.json: %v", err))
	}
	return t
}()

const (
	FindingOS      = "eol.os"
	FindingRuntime = "eol.runtime"
)

type runtime struct {
	product string
	env     string
	cycle   func(string) string
}

var (
	majorRE      = regexp.MustCompile(`^v?(\d+)`)
	majorMinorRE = regexp.MustCompile(`^v?(\d+\.\d+)`)
	javaRE       = regexp.MustCompile(`^(?:jdk-?|jre-?)?(?:1\.)?(\d+)`)
)

func first(re *regexp.Regexp) func(string) string {
	return func(s string) string {
		if m := re.FindStringSubmatch(s); m != nil {
			return m[1]
		}
		return ""
	}
}

// images maps official Docker Hub repositories to the runtime they ship and the env var holding its version.
var images = map[string]runtime{
	"node":            {"node", "NODE_VERSION", first(majorRE)},
	"python":          {"python", "PYTHON_VERSION", first(majorMinorRE)},
	"ruby":            {"ruby", "RUBY_VERSION", first(majorMinorRE)},
	"golang":          {"go", "GOLANG_VERSION", first(majorMinorRE)},
	"eclipse-temurin": {"eclipse-temurin", "JAVA_VERSION", first(javaRE)},
}

func image(repo string) (runtime, bool) {
	name, ok := strings.CutPrefix(repo, "docker.io/library/")
	if !ok {
		name = repo
	}
	r, ok := images[name]
	return r, ok
}

// Runtime reports the runtime of an official image (canonical repository, e.g. docker.io/library/node) as end of life
// at now. The version comes from the image config env (NODE_VERSION=14.21.3, ...), else from tag ("14-alpine").
func Runtime(repo string, env []string, tag string, now time.Time) (core.Finding, bool) {
	rt, ok := image(repo)
	if !ok {
		return core.Finding{}, false
	}
	version := tag
	for _, e := range env {
		if v, ok := strings.CutPrefix(e, rt.env+"="); ok {
			version = v
		}
	}
	cycle := rt.cycle(version)
	p := data.Products[rt.product]
	end, ok := p.EOL[cycle]
	if cycle == "" || !ok {
		return core.Finding{}, false
	}
	d, err := time.Parse(time.DateOnly, end)
	if err != nil || now.Before(d) {
		return core.Finding{}, false
	}
	when := " (end of life " + end + ")"
	if d.Year() == 1 {
		when = ""
	}
	return core.Finding{
		ID:          FindingRuntime,
		Severity:    core.SeverityHigh,
		Title:       fmt.Sprintf("%s %s is end of life%s", rt.product, cycle, when),
		Description: fmt.Sprintf("%s %s no longer receives security fixes. Source: %s, retrieved %s.", rt.product, cycle, strings.ReplaceAll(data.Source, "{product}", p.EndOfLifeDate), data.Retrieved),
		Location:    repo,
		URL:         "https://endoflife.date/" + p.EndOfLifeDate,
	}, true
}

// ForTag is Runtime for an image reference such as "node:14", "docker.io/library/node:14-alpine" or "python:3.8".
func ForTag(ref string, now time.Time) (core.Finding, bool) {
	i := strings.LastIndex(ref, ":")
	if i < 0 || strings.Contains(ref[i:], "/") {
		return core.Finding{}, false
	}
	return Runtime(ref[:i], nil, ref[i+1:], now)
}

// OS is the finding for an operating system the scanner reports as end of service life.
func OS(family, name, location string) core.Finding {
	return core.Finding{
		ID:          FindingOS,
		Severity:    core.SeverityHigh,
		Title:       fmt.Sprintf("%s %s is end of life", family, name),
		Description: "The base operating system no longer receives security updates, so its vulnerabilities are no longer fixed or fully reported.",
		Location:    location,
	}
}

// Is reports whether f is an end-of-life finding.
func Is(f core.Finding) bool { return strings.HasPrefix(f.ID, "eol.") }
