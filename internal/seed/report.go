package seed

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
)

// WriteJSON renders the plan as indented JSON.
func (p *Plan) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(p)
}

const topSources = 10

// WriteMarkdown renders the human-readable report.
func (p *Plan) WriteMarkdown(w io.Writer) error {
	var sb strings.Builder
	fmt.Fprintf(&sb, "# Yardlock seed plan\n\nGenerated %s. Proposed expiry %s. Nothing is approved by this plan.\n\n",
		p.GeneratedAt.Format(time.DateOnly), p.ExpiresAt.Format(time.DateOnly))
	target := "the end of each entry's promotion chain (normally prod)"
	if p.Target != "" {
		target = p.Target
	}
	fmt.Fprintf(&sb, "Target: %s. Each request is decided feed by feed along the chain, by that feed's seed gate, "+
		"policy and approvers, up to the target; no manual promote is needed.\n\n", target)
	fmt.Fprintf(&sb, "Entries: %d\n\n", len(p.Entries))

	byFormat, byFeed, bySource := map[string]int{}, map[string]int{}, map[string]int{}
	warned := 0
	for _, e := range p.Entries {
		byFormat[string(e.Format)]++
		for _, f := range e.Feeds {
			byFeed[f]++
		}
		for _, s := range e.Sources {
			bySource[s.Kind+" "+s.Location]++
		}
		warned += len(e.Warnings)
	}
	table := func(title string, m map[string]int) {
		fmt.Fprintf(&sb, "## %s\n\n| Name | Entries |\n|---|---|\n", title)
		for _, k := range sortedKeys(m) {
			fmt.Fprintf(&sb, "| %s | %d |\n", k, m[k])
		}
		sb.WriteString("\n")
	}
	table("By format", byFormat)
	table("By requested feed", byFeed)

	type kv struct {
		k string
		n int
	}
	var top []kv
	for k, n := range bySource {
		top = append(top, kv{k, n})
	}
	sort.Slice(top, func(i, j int) bool {
		if top[i].n != top[j].n {
			return top[i].n > top[j].n
		}
		return top[i].k < top[j].k
	})
	if len(top) > topSources {
		top = top[:topSources]
	}
	sb.WriteString("## Top sources\n\n| Source | Entries |\n|---|---|\n")
	for _, t := range top {
		fmt.Fprintf(&sb, "| %s | %d |\n", t.k, t.n)
	}

	sb.WriteString("\n## Warnings\n\n")
	if warned == 0 && len(p.Warnings) == 0 {
		sb.WriteString("None.\n")
	}
	for _, e := range p.Entries {
		for _, m := range e.Warnings {
			fmt.Fprintf(&sb, "- %s `%s@%s`: %s\n", e.Format, e.Package, e.Version, m)
		}
	}
	for _, wn := range p.Warnings {
		if wn.Source == "" {
			fmt.Fprintf(&sb, "- %s\n", wn.Message)
		} else {
			fmt.Fprintf(&sb, "- %s: %s\n", wn.Source, wn.Message)
		}
	}
	_, err := io.WriteString(w, sb.String())
	return err
}
