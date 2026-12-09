package vuln

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/scan/eol"
)

const maxDescription = 2000

func trim(s string) string {
	if len(s) > maxDescription {
		return s[:maxDescription]
	}
	return s
}

func parseLevel(s string) core.Severity {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "CRITICAL":
		return core.SeverityCritical
	case "HIGH":
		return core.SeverityHigh
	case "MEDIUM", "MODERATE":
		return core.SeverityMedium
	case "LOW":
		return core.SeverityLow
	case "INFO", "NONE":
		return core.SeverityInfo
	}
	return core.SeverityUnknown
}

func scoreLevel(s string) core.Severity {
	v, err := strconv.ParseFloat(s, 64)
	switch {
	case err != nil:
		return core.SeverityUnknown
	case v >= 9:
		return core.SeverityCritical
	case v >= 7:
		return core.SeverityHigh
	case v >= 4:
		return core.SeverityMedium
	case v > 0:
		return core.SeverityLow
	}
	return core.SeverityInfo
}

func sortFindings(fs []core.Finding) {
	slices.SortStableFunc(fs, func(a, b core.Finding) int {
		if a.Severity != b.Severity {
			return int(b.Severity) - int(a.Severity)
		}
		return strings.Compare(a.ID+a.Location+a.Title, b.ID+b.Location+b.Title)
	})
}

type trivyReport struct {
	Results []struct {
		Target          string
		Vulnerabilities []struct {
			VulnerabilityID  string
			PkgName          string
			InstalledVersion string
			FixedVersion     string
			Severity         string
			Title            string
			Description      string
			PrimaryURL       string
			References       []string
		}
	}
}

func parseTrivy(b []byte) ([]core.Finding, error) {
	var r trivyReport
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("trivy output: %w", err)
	}
	var out []core.Finding
	for _, res := range r.Results {
		for _, v := range res.Vulnerabilities {
			url := v.PrimaryURL
			if url == "" && len(v.References) > 0 {
				url = v.References[0]
			}
			title := v.Title
			if title == "" {
				title = v.VulnerabilityID
			}
			out = append(out, core.Finding{
				ID:          v.VulnerabilityID,
				Severity:    normalizeSeverity(parseLevel(v.Severity)),
				Title:       fmt.Sprintf("%s@%s: %s", v.PkgName, v.InstalledVersion, title),
				Description: trim(v.Description),
				Location:    res.Target,
				FixedIn:     v.FixedVersion,
				URL:         url,
			})
		}
	}
	sortFindings(out)
	return out, nil
}

type trivyMeta struct {
	Metadata struct {
		OS *struct {
			Family string
			Name   string
			EOSL   bool
		}
		ImageConfig struct {
			Config struct{ Env []string } `json:"config"`
		}
	}
}

// trivyEOL turns trivy's end-of-service-life OS flag and the image's runtime version into eol.* findings.
func trivyEOL(b []byte, repo string, now time.Time) ([]core.Finding, error) {
	var m trivyMeta
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("trivy output: %w", err)
	}
	var out []core.Finding
	if o := m.Metadata.OS; o != nil && o.EOSL {
		out = append(out, eol.OS(o.Family, o.Name, repo))
	}
	if f, ok := eol.Runtime(repo, m.Metadata.ImageConfig.Config.Env, "", now); ok {
		out = append(out, f)
	}
	return out, nil
}

type osvReport struct {
	Results []struct {
		Source   struct{ Path string }
		Packages []struct {
			Package struct{ Name, Version, Ecosystem string }
			Vulns   []struct {
				ID               string
				Summary          string
				Details          string
				DatabaseSpecific struct{ Severity string } `json:"database_specific"`
				Affected         []struct {
					Package struct{ Name, Ecosystem string }
					Ranges  []struct {
						Events []struct{ Fixed string }
					}
				}
				References []struct{ Type, URL string }
			} `json:"vulnerabilities"`
			Groups []struct {
				IDs         []string `json:"ids"`
				MaxSeverity string   `json:"max_severity"`
			} `json:"groups"`
		}
	}
}

func parseOSV(b []byte) ([]core.Finding, error) {
	var r osvReport
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("osv-scanner output: %w", err)
	}
	var out []core.Finding
	for _, res := range r.Results {
		for _, p := range res.Packages {
			for _, v := range p.Vulns {
				sev := parseLevel(v.DatabaseSpecific.Severity)
				if sev == core.SeverityUnknown {
					for _, g := range p.Groups {
						if slices.Contains(g.IDs, v.ID) {
							sev = max(sev, scoreLevel(g.MaxSeverity))
						}
					}
				}
				var fixed []string
				for _, a := range v.Affected {
					if a.Package.Name != p.Package.Name {
						continue
					}
					for _, rg := range a.Ranges {
						for _, e := range rg.Events {
							if e.Fixed != "" && !slices.Contains(fixed, e.Fixed) {
								fixed = append(fixed, e.Fixed)
							}
						}
					}
				}
				url := "https://osv.dev/" + v.ID
				for _, ref := range v.References {
					if ref.Type == "ADVISORY" {
						url = ref.URL
						break
					}
				}
				title := v.Summary
				if title == "" {
					title = v.ID
				}
				out = append(out, core.Finding{
					ID:          v.ID,
					Severity:    normalizeSeverity(sev),
					Title:       fmt.Sprintf("%s@%s: %s", p.Package.Name, p.Package.Version, title),
					Description: trim(v.Details),
					Location:    res.Source.Path,
					FixedIn:     strings.Join(fixed, ", "),
					URL:         url,
				})
			}
		}
	}
	sortFindings(out)
	return out, nil
}

func summarize(name string, fs []core.Finding) string {
	var ends []string
	for _, f := range fs {
		if eol.Is(f) {
			ends = append(ends, f.Title)
		}
	}
	if len(ends) > 0 {
		return summarize(name, slices.DeleteFunc(slices.Clone(fs), eol.Is)) + "; " + strings.Join(ends, "; ")
	}
	if len(fs) == 0 {
		return name + ": no known vulnerabilities"
	}
	var n [6]int
	for _, f := range fs {
		n[f.Severity]++
	}
	return fmt.Sprintf("%s: %d findings (critical %d, high %d, medium %d, low %d)",
		name, len(fs), n[core.SeverityCritical], n[core.SeverityHigh], n[core.SeverityMedium], n[core.SeverityLow])
}
