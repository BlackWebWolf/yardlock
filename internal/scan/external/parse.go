package external

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/scan/vuln"
)

// Output formats an external check may emit.
const (
	OutputSARIF     = "sarif"
	OutputCycloneDX = "cyclonedx-vex"
	OutputOSV       = "osv"
)

// severities maps a tool's own severity label (lower case) to ours; labels not in it are parsed as
// critical/high/medium/low/info, SARIF levels error/warning/note/none as high/medium/low/info.
type severities map[string]core.Severity

func (m severities) of(label string) core.Severity {
	l := strings.ToLower(strings.TrimSpace(label))
	if s, ok := m[l]; ok {
		return s
	}
	switch l {
	case "error":
		return core.SeverityHigh
	case "warning":
		return core.SeverityMedium
	case "note":
		return core.SeverityLow
	case "none", "negligible":
		return core.SeverityInfo
	}
	return vuln.ParseLevel(l)
}

func parse(output string, b []byte, sev severities) ([]core.Finding, error) {
	var fs []core.Finding
	var err error
	switch output {
	case OutputSARIF:
		fs, err = parseSARIF(b, sev)
	case OutputCycloneDX:
		fs, err = parseCycloneDX(b, sev)
	case OutputOSV:
		fs, err = parseOSV(b, sev)
	default:
		return nil, fmt.Errorf("%w: output %q", core.ErrInvalid, output)
	}
	if err != nil {
		return nil, err
	}
	for i := range fs {
		fs[i].Severity = vuln.NormalizeSeverity(fs[i].Severity)
		fs[i].Description = vuln.Trim(fs[i].Description)
	}
	vuln.SortFindings(fs)
	return fs, nil
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifRule struct {
	ID               string    `json:"id"`
	ShortDescription sarifText `json:"shortDescription"`
	FullDescription  sarifText `json:"fullDescription"`
	HelpURI          string    `json:"helpUri"`
	Properties       struct {
		SecuritySeverity string `json:"security-severity"`
	} `json:"properties"`
}

type sarifLog struct {
	Version string `json:"version"`
	Runs    []struct {
		Tool struct {
			Driver struct {
				Rules []sarifRule `json:"rules"`
			} `json:"driver"`
		} `json:"tool"`
		Results []struct {
			RuleID    string    `json:"ruleId"`
			Level     string    `json:"level"`
			Message   sarifText `json:"message"`
			Locations []struct {
				PhysicalLocation struct {
					ArtifactLocation struct {
						URI string `json:"uri"`
					} `json:"artifactLocation"`
				} `json:"physicalLocation"`
			} `json:"locations"`
			Suppressions  []json.RawMessage `json:"suppressions"`
			BaselineState string            `json:"baselineState"`
		} `json:"results"`
	} `json:"runs"`
}

// parseSARIF reads SARIF 2.1.0. Severity: the rule's security-severity score, else the result level (default
// "warning" per the spec). Suppressed and absent results are skipped.
func parseSARIF(b []byte, sev severities) ([]core.Finding, error) {
	var l sarifLog
	if err := json.Unmarshal(b, &l); err != nil {
		return nil, fmt.Errorf("sarif output: %w", err)
	}
	if l.Version != "2.1.0" {
		return nil, fmt.Errorf("%w: sarif version %q, want 2.1.0", core.ErrInvalid, l.Version)
	}
	var out []core.Finding
	for _, run := range l.Runs {
		rules := run.Tool.Driver.Rules
		for _, r := range run.Results {
			if len(r.Suppressions) > 0 || r.BaselineState == "absent" {
				continue
			}
			f := core.Finding{ID: r.RuleID, Title: r.Message.Text}
			level := r.Level
			if level == "" {
				level = "warning"
			}
			f.Severity = sev.of(level)
			if i := slices.IndexFunc(rules, func(x sarifRule) bool { return x.ID == r.RuleID }); i >= 0 {
				rule := rules[i]
				if s := vuln.ScoreLevel(rule.Properties.SecuritySeverity); rule.Properties.SecuritySeverity != "" && s != core.SeverityUnknown {
					f.Severity = s
				}
				if rule.ShortDescription.Text != "" {
					f.Title = rule.ShortDescription.Text
				}
				f.Description = rule.FullDescription.Text
				f.URL = rule.HelpURI
			}
			if len(r.Locations) > 0 {
				f.Location = strings.TrimPrefix(r.Locations[0].PhysicalLocation.ArtifactLocation.URI, "/")
			}
			out = append(out, f)
		}
	}
	return out, nil
}

type cdxBOM struct {
	BOMFormat  string `json:"bomFormat"`
	Components []struct {
		Ref     string `json:"bom-ref"`
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"components"`
	Vulnerabilities []struct {
		ID     string `json:"id"`
		Source struct {
			URL string `json:"url"`
		} `json:"source"`
		Ratings []struct {
			Severity string `json:"severity"`
		} `json:"ratings"`
		Description string `json:"description"`
		Detail      string `json:"detail"`
		Analysis    struct {
			State string `json:"state"`
		} `json:"analysis"`
		Affects []struct {
			Ref      string `json:"ref"`
			Versions []struct {
				Version string `json:"version"`
				Range   string `json:"range"`
				Status  string `json:"status"`
			} `json:"versions"`
		} `json:"affects"`
	} `json:"vulnerabilities"`
}

// parseCycloneDX reads the vulnerabilities of a CycloneDX JSON BOM or VEX. A VEX analysis state of not_affected,
// false_positive or resolved drops the entry. Severity is the highest rating; fixed versions come from
// "unaffected" ranges of the form vers:<type>/>=X.
func parseCycloneDX(b []byte, sev severities) ([]core.Finding, error) {
	var bom cdxBOM
	if err := json.Unmarshal(b, &bom); err != nil {
		return nil, fmt.Errorf("cyclonedx output: %w", err)
	}
	if bom.BOMFormat != "CycloneDX" {
		return nil, fmt.Errorf("%w: not a CycloneDX document", core.ErrInvalid)
	}
	comp := map[string]string{}
	for _, c := range bom.Components {
		comp[c.Ref] = c.Name + "@" + c.Version
	}
	var out []core.Finding
	for _, v := range bom.Vulnerabilities {
		switch v.Analysis.State {
		case "not_affected", "false_positive", "resolved", "resolved_with_pedigree":
			continue
		}
		f := core.Finding{ID: v.ID, Description: v.Description, URL: v.Source.URL}
		for _, r := range v.Ratings {
			if r.Severity != "" {
				f.Severity = max(f.Severity, sev.of(r.Severity))
			}
		}
		var fixed []string
		for _, a := range v.Affects {
			if f.Location == "" {
				f.Location = comp[a.Ref]
				if f.Location == "" {
					f.Location = a.Ref
				}
			}
			for _, ver := range a.Versions {
				if ver.Status != "unaffected" {
					continue
				}
				if _, r, ok := strings.Cut(ver.Range, "/>="); ok && !slices.Contains(fixed, r) {
					fixed = append(fixed, r)
				}
			}
		}
		f.FixedIn = strings.Join(fixed, ", ")
		f.Title = v.ID
		if f.Location != "" {
			f.Title = f.Location + ": " + v.ID
		}
		out = append(out, f)
	}
	return out, nil
}

type osvRecord struct {
	ID               string `json:"id"`
	Summary          string `json:"summary"`
	Details          string `json:"details"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
	Affected []struct {
		Package struct{ Name string } `json:"package"`
		Ranges  []struct {
			Events []struct {
				Fixed string `json:"fixed"`
			} `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
	References []struct{ Type, URL string } `json:"references"`
}

// parseOSV reads osv-scanner JSON ({"results": ...}) or OSV schema records (an array, or {"vulns": [...]}).
func parseOSV(b []byte, sev severities) ([]core.Finding, error) {
	trimmed := bytes.TrimSpace(b)
	var recs []osvRecord
	switch {
	case bytes.HasPrefix(trimmed, []byte("[")):
		if err := json.Unmarshal(trimmed, &recs); err != nil {
			return nil, fmt.Errorf("osv output: %w", err)
		}
	default:
		var doc struct {
			Results json.RawMessage `json:"results"`
			Vulns   []osvRecord     `json:"vulns"`
		}
		if err := json.Unmarshal(trimmed, &doc); err != nil {
			return nil, fmt.Errorf("osv output: %w", err)
		}
		if doc.Results != nil {
			return vuln.ParseOSV(trimmed)
		}
		recs = doc.Vulns
	}
	out := make([]core.Finding, 0, len(recs))
	for _, r := range recs {
		var fixed []string
		pkg := ""
		for _, a := range r.Affected {
			if pkg == "" {
				pkg = a.Package.Name
			}
			for _, rg := range a.Ranges {
				for _, e := range rg.Events {
					if e.Fixed != "" && !slices.Contains(fixed, e.Fixed) {
						fixed = append(fixed, e.Fixed)
					}
				}
			}
		}
		url := "https://osv.dev/" + r.ID
		for _, ref := range r.References {
			if ref.Type == "ADVISORY" {
				url = ref.URL
				break
			}
		}
		title := r.Summary
		if title == "" {
			title = r.ID
		}
		if pkg != "" {
			title = pkg + ": " + title
		}
		out = append(out, core.Finding{ID: r.ID, Severity: sev.of(r.DatabaseSpecific.Severity), Title: title,
			Description: r.Details, Location: pkg, FixedIn: strings.Join(fixed, ", "), URL: url})
	}
	return out, nil
}
