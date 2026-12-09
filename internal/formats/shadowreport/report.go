// Package shadowreport lists what shadow-mode feeds served that enforce mode would have refused.
package shadowreport

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

const maxEntries = 1000

type Entry struct {
	Format    core.Format `json:"format"`
	Package   string      `json:"package"`
	Version   string      `json:"version"`
	Count     int64       `json:"count"`
	FirstSeen time.Time   `json:"first_seen"`
	LastSeen  time.Time   `json:"last_seen"`
	Projects  []string    `json:"ci_projects"`
	Pipelines []string    `json:"ci_pipelines"`
}

type FeedReport struct {
	Feed    string  `json:"feed"`
	Entries []Entry `json:"entries"`
}

type Report struct {
	GeneratedAt time.Time    `json:"generated_at"`
	Since       *time.Time   `json:"since,omitempty"`
	Feeds       []FeedReport `json:"feeds"`
}

// Build reads would-block records of feed (empty = all feeds) since since (zero = all time) from the catalog stats.
func Build(ctx context.Context, cat core.Catalog, feed string, since, now time.Time) (Report, error) {
	stats, err := cat.MostBlocked(ctx, core.BlockedFilter{Feed: feed, Since: since, Limit: maxEntries, WouldBlock: true})
	if err != nil {
		return Report{}, err
	}
	rep := Report{GeneratedAt: now.UTC(), Feeds: []FeedReport{}}
	if !since.IsZero() {
		s := since.UTC()
		rep.Since = &s
	}
	idx := map[string]int{}
	for _, s := range stats {
		i, ok := idx[s.Feed]
		if !ok {
			i = len(rep.Feeds)
			idx[s.Feed] = i
			rep.Feeds = append(rep.Feeds, FeedReport{Feed: s.Feed, Entries: []Entry{}})
		}
		rep.Feeds[i].Entries = append(rep.Feeds[i].Entries, Entry{
			Format: s.Ref.Format, Package: s.Ref.Name, Version: s.Version, Count: s.Count,
			FirstSeen: s.FirstAt.UTC(), LastSeen: s.LastAt.UTC(),
			Projects: nonNil(s.Projects), Pipelines: nonNil(s.Pipelines),
		})
	}
	sort.Slice(rep.Feeds, func(i, j int) bool { return rep.Feeds[i].Feed < rep.Feeds[j].Feed })
	return rep, nil
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func (r Report) JSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

func (r Report) Markdown(w io.Writer) error {
	var b strings.Builder
	b.WriteString("# Would-block report\n\n")
	fmt.Fprintf(&b, "Generated %s", r.GeneratedAt.Format(time.RFC3339))
	if r.Since != nil {
		fmt.Fprintf(&b, ", since %s", r.Since.Format(time.RFC3339))
	}
	b.WriteString(".\n")
	if len(r.Feeds) == 0 {
		b.WriteString("\nNo shadow-mode requests would have been blocked.\n")
	}
	for _, f := range r.Feeds {
		fmt.Fprintf(&b, "\n## Feed %s\n\n", f.Feed)
		b.WriteString("| Package | Version | Requests | First seen | Last seen | CI projects | CI pipelines |\n")
		b.WriteString("|---|---|---:|---|---|---|---|\n")
		for _, e := range f.Entries {
			fmt.Fprintf(&b, "| %s:%s | %s | %d | %s | %s | %s | %s |\n", e.Format, cell(e.Package), cell(e.Version), e.Count,
				e.FirstSeen.Format(time.RFC3339), e.LastSeen.Format(time.RFC3339), cell(strings.Join(e.Projects, ", ")), cell(strings.Join(e.Pipelines, ", ")))
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func cell(s string) string {
	if s == "" {
		return "-"
	}
	return strings.ReplaceAll(s, "|", `\|`)
}
