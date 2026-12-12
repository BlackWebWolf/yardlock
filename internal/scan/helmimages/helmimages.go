// Package helmimages lists the container images a Helm chart deploys with its default values, without rendering
// it: image maps and strings in values.yaml (subcharts included) and literal image: lines in templates.
package helmimages

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/BlackWebWolf/yardlock/internal/check"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

const (
	Name        = "helm-images"
	RuleImage   = "helm-image"
	maxFile     = 4 << 20
	maxTotal    = 128 << 20
	maxEntries  = 20000
	maxNesting  = 3
	maxListed   = 10
	maxFindings = 500
)

var Check = check.Descriptor{
	Name:    Name,
	Kinds:   []check.Kind{check.KindInventory},
	Formats: []core.Format{core.FormatHelm},
	Doc:     "images a Helm chart deploys with its default values (values.yaml and literal template refs), reported as info",
	New:     func(check.Deps) (core.Scanner, error) { return &Scanner{}, nil },
}

type Scanner struct{}

func (*Scanner) Name() string { return Name }

func (*Scanner) Applies(f core.Format) bool { return f == core.FormatHelm }

func (*Scanner) Scan(ctx context.Context, a core.Artifact) (core.ScanVerdict, error) {
	start := time.Now()
	var chart *core.VersionFile
	for i, f := range a.Files {
		if strings.HasSuffix(f.Path, ".tgz") {
			chart = &a.Files[i]
		}
	}
	if chart == nil {
		return core.ScanVerdict{}, fmt.Errorf("%w: no chart archive", core.ErrInvalid)
	}
	rc, err := a.Open(ctx, *chart)
	if err != nil {
		return core.ScanVerdict{}, err
	}
	defer func() { _ = rc.Close() }()
	refs, err := Images(rc)
	if err != nil {
		return core.ScanVerdict{}, err
	}
	v := core.ScanVerdict{Scanner: Name, Status: core.VerdictPass, StartedAt: start}
	var names []string
	for _, r := range refs {
		if len(v.Findings) < maxFindings {
			v.Findings = append(v.Findings, core.Finding{ID: RuleImage, Severity: core.SeverityInfo, Title: r.Image,
				Description: "deployed with the chart's default values; request it as an oci package", Location: r.Source})
		}
		if !slices.Contains(names, r.Image) {
			names = append(names, r.Image)
		}
	}
	switch {
	case len(names) == 0:
		v.Summary = "helm-images: no image references found in default values or templates"
	case len(names) > maxListed:
		v.Summary = fmt.Sprintf("helm-images: %d images, e.g. %s", len(names), strings.Join(names[:maxListed], ", "))
	default:
		v.Summary = fmt.Sprintf("helm-images: %s", strings.Join(names, ", "))
	}
	v.FinishedAt = time.Now()
	return v, nil
}

// Ref is one image reference and where it was found.
type Ref struct {
	Image  string
	Source string
}

type chartFiles struct {
	values    map[string][]byte // chart dir -> values.yaml
	templates map[string][]byte // path -> template
	chartYAML map[string][]byte // chart dir -> Chart.yaml
}

// Images reads a chart archive (gzip tar) and returns the image references of the chart and its subcharts.
func Images(r io.Reader) ([]Ref, error) {
	total := int64(0)
	var out []Ref
	err := walkArchive(r, "", 0, &total, &out)
	return out, err
}

var (
	errTooLarge  = errors.New("chart archive exceeds the unpack limit")
	templateLine = regexp.MustCompile(`(?m)^\s*-?\s*image:\s*["']?([A-Za-z0-9][A-Za-z0-9._/:@-]*[A-Za-z0-9])["']?\s*$`)
)

func walkArchive(r io.Reader, prefix string, depth int, total *int64, out *[]Ref) error {
	if depth > maxNesting {
		return nil
	}
	zr, err := gzip.NewReader(r)
	if err != nil {
		return fmt.Errorf("%w: chart archive: %v", core.ErrInvalid, err)
	}
	defer func() { _ = zr.Close() }()
	tr := tar.NewReader(zr)
	cf := chartFiles{values: map[string][]byte{}, templates: map[string][]byte{}, chartYAML: map[string][]byte{}}
	for n := 0; ; n++ {
		if n > maxEntries {
			return fmt.Errorf("%w: chart archive has more than %d entries", core.ErrInvalid, maxEntries)
		}
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("%w: chart archive: %v", core.ErrInvalid, err)
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		name := path.Clean(strings.TrimPrefix(h.Name, "./"))
		base, dir := path.Base(name), path.Dir(name)
		wanted := base == "values.yaml" || base == "Chart.yaml" || strings.HasSuffix(base, ".tgz") ||
			(path.Base(dir) == "templates" && (strings.HasSuffix(base, ".yaml") || strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".tpl")))
		if !wanted || h.Size > maxFile*4 {
			continue
		}
		*total += h.Size
		if *total > maxTotal {
			return fmt.Errorf("%w: %w", core.ErrInvalid, errTooLarge)
		}
		b, err := io.ReadAll(io.LimitReader(tr, maxFile*4+1))
		if err != nil {
			return fmt.Errorf("%w: chart archive: %v", core.ErrInvalid, err)
		}
		switch {
		case strings.HasSuffix(base, ".tgz") && path.Base(dir) == "charts":
			if err := walkArchive(bytes.NewReader(b), prefix+name+"!", depth+1, total, out); err != nil {
				return err
			}
		case base == "values.yaml":
			cf.values[dir] = b
		case base == "Chart.yaml":
			cf.chartYAML[dir] = b
		case path.Base(dir) == "templates":
			cf.templates[name] = b
		}
	}
	for _, dir := range sortedKeys(cf.values) {
		appVersion := chartAppVersion(cf.chartYAML[dir])
		var doc any
		if yaml.Unmarshal(cf.values[dir], &doc) != nil {
			continue
		}
		walkValues(doc, "", func(at, img string) {
			*out = appendRef(*out, Ref{Image: img, Source: prefix + dir + "/values.yaml:" + at})
		}, appVersion)
	}
	for _, name := range sortedKeys(cf.templates) {
		for _, m := range templateLine.FindAllSubmatch(cf.templates[name], -1) {
			*out = appendRef(*out, Ref{Image: string(m[1]), Source: prefix + name})
		}
	}
	return nil
}

func sortedKeys(m map[string][]byte) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	slices.Sort(ks)
	return ks
}

func appendRef(out []Ref, r Ref) []Ref {
	if slices.Contains(out, r) {
		return out
	}
	return append(out, r)
}

func chartAppVersion(b []byte) string {
	var c struct {
		AppVersion string `yaml:"appVersion"`
	}
	_ = yaml.Unmarshal(b, &c)
	return c.AppVersion
}

// walkValues reports every "image" key holding a reference string or a {registry, repository, tag, digest} map.
func walkValues(n any, at string, found func(at, img string), appVersion string) {
	switch v := n.(type) {
	case map[string]any:
		for _, k := range sortedAnyKeys(v) {
			child := v[k]
			p := k
			if at != "" {
				p = at + "." + k
			}
			if strings.EqualFold(k, "image") {
				if img := imageOf(child, appVersion); img != "" {
					found(p, img)
					continue
				}
			}
			walkValues(child, p, found, appVersion)
		}
	case []any:
		for i, c := range v {
			walkValues(c, fmt.Sprintf("%s[%d]", at, i), found, appVersion)
		}
	}
}

func sortedAnyKeys(m map[string]any) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	slices.Sort(ks)
	return ks
}

var plainRef = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/:@-]*$`)

func imageOf(n any, appVersion string) string {
	switch v := n.(type) {
	case string:
		if plainRef.MatchString(v) && strings.ContainsAny(v, "/:") {
			return v
		}
	case map[string]any:
		repo, _ := v["repository"].(string)
		if repo == "" {
			repo, _ = v["name"].(string)
		}
		if repo == "" || !plainRef.MatchString(repo) {
			return ""
		}
		if reg, _ := v["registry"].(string); reg != "" && plainRef.MatchString(reg) {
			repo = reg + "/" + repo
		}
		tag := scalar(v["tag"])
		if tag == "" && appVersion != "" {
			tag = appVersion
		}
		if tag != "" && !strings.Contains(repo, "@") {
			repo += ":" + tag
		}
		if d := scalar(v["digest"]); strings.HasPrefix(d, "sha256:") {
			repo += "@" + d
		}
		return repo
	}
	return ""
}

func scalar(n any) string {
	switch v := n.(type) {
	case string:
		return v
	case int, int64, float64:
		return fmt.Sprint(v)
	}
	return ""
}
