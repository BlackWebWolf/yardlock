package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

var sbomSpec = spec{
	name: "sbom", summary: "export what a feed allows as a CycloneDX 1.6 SBOM", usage: "--feed prod > prod.cdx.json",
	flags: func(o *opts, fs *flag.FlagSet) {
		fs.Var(&o.feeds, "feed", "feed to export (default $YARDLOCK_FEED)")
	},
	run: func(ctx context.Context, r *runner, pos []string) error {
		if len(pos) != 0 {
			return usagef("unexpected arguments: %s", strings.Join(pos, " "))
		}
		feed, err := r.oneFeed()
		if err != nil {
			return err
		}
		c, err := r.api()
		if err != nil {
			return err
		}
		raw, err := c.do(ctx, "GET", "/feeds/"+url.PathEscape(feed)+"/sbom", nil, nil)
		if err != nil {
			return err
		}
		return r.printJSON(json.RawMessage(raw))
	},
}

// oneFeed is the single --feed, or $YARDLOCK_FEED.
func (r *runner) oneFeed() (string, error) {
	switch {
	case len(r.o.feeds) == 1:
		return r.o.feeds[0], nil
	case len(r.o.feeds) > 1:
		return "", usagef("expected one --feed")
	case r.env.Getenv("YARDLOCK_FEED") != "":
		return r.env.Getenv("YARDLOCK_FEED"), nil
	}
	return "", usagef("--feed is required (or set YARDLOCK_FEED)")
}

var whereUsedSpec = spec{
	name: "where-used", summary: "show which clients (CI projects, tokens) pulled a package, by version and feed",
	usage: "<format> <name> [<version>] [--range '<4.17.21'] [--feed NAME] [--since 90d]",
	flags: func(o *opts, fs *flag.FlagSet) {
		fs.Var(&o.feeds, "feed", "only pulls from this feed")
		fs.StringVar(&o.rng, "range", "", "semver constraint, e.g. '<4.17.21' or '>=1.2 <1.3'")
		fs.StringVar(&o.since, "since", "90d", "how far back: a duration (90d, 2w, 12h), a date or an RFC 3339 time")
	},
	run: runWhereUsed,
}

type usageRow struct {
	Version       string    `json:"version"`
	Feed          string    `json:"feed"`
	Client        *string   `json:"client"`
	ClientName    *string   `json:"client_name"`
	FirstPulledAt time.Time `json:"first_pulled_at"`
	LastPulledAt  time.Time `json:"last_pulled_at"`
	Pulls         int64     `json:"pulls"`
}

type usageReport struct {
	Format  string     `json:"format"`
	Name    string     `json:"name"`
	Since   time.Time  `json:"since"`
	Clients int        `json:"clients"`
	Items   []usageRow `json:"items"`
}

func runWhereUsed(ctx context.Context, r *runner, pos []string) error {
	if len(pos) < 2 || len(pos) > 3 {
		return usagef("expected <format> <name> [<version>]")
	}
	format, name := pos[0], pos[1]
	if !core.Format(format).Valid() {
		return usagef("unknown format %q (npm, terraform, terraform-module, oci, raw, go, helm)", format)
	}
	if len(r.o.feeds) > 1 {
		return usagef("expected at most one --feed")
	}
	q := url.Values{"since": {r.o.since}}
	if len(pos) == 3 {
		if r.o.rng != "" {
			return usagef("give a version or --range, not both")
		}
		q.Set("version", pos[2])
	}
	if r.o.rng != "" {
		q.Set("range", r.o.rng)
	}
	if len(r.o.feeds) == 1 {
		q.Set("feed", r.o.feeds[0])
	}
	rep, raw, err := fetch[usageReport](ctx, r, "GET", "/packages/"+format+"/"+url.PathEscape(name)+"/usage", q, nil)
	if err != nil {
		return err
	}
	if r.o.json {
		return r.printJSON(raw)
	}
	what := format + " " + name
	if len(pos) == 3 {
		what += " " + pos[2]
	} else if r.o.rng != "" {
		what += " " + r.o.rng
	}
	since := rep.Since.UTC().Format(time.DateOnly)
	if len(rep.Items) == 0 {
		_, _ = fmt.Fprintf(r.out, "%s: no pulls since %s\n", what, since)
		return nil
	}
	_, _ = fmt.Fprintf(r.out, "%s: %d %s since %s\n\n", what, rep.Clients, plural(rep.Clients, "client", "clients"), since)
	tw := newTable(r.out)
	row(tw, "VERSION", "FEED", "CLIENT", "PULLS", "FIRST", "LAST")
	for _, u := range rep.Items {
		client := "(anonymous)"
		if u.ClientName != nil {
			client = *u.ClientName
		}
		row(tw, u.Version, u.Feed, client, u.Pulls, u.FirstPulledAt.UTC().Format(time.DateOnly), u.LastPulledAt.UTC().Format(time.DateOnly))
	}
	return tw.Flush()
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

var changesSpec = spec{
	name: "changes", summary: "list what was approved, promoted, rejected, revoked or expired in a feed",
	usage: "--feed prod [--since 30d] [--until DATE] [--format table|json|csv]",
	flags: func(o *opts, fs *flag.FlagSet) {
		fs.Var(&o.feeds, "feed", "feed to report on (default $YARDLOCK_FEED)")
		fs.StringVar(&o.since, "since", "30d", "start: a duration back from now (30d, 2w, 12h), a date or an RFC 3339 time")
		fs.StringVar(&o.until, "until", "", "end, same forms as --since (default now)")
		fs.StringVar(&o.format, "format", "table", "output format: table, json or csv")
	},
	run: runChanges,
}

type change struct {
	At         time.Time `json:"at"`
	Change     string    `json:"change"`
	Format     string    `json:"format"`
	Package    string    `json:"package"`
	Version    string    `json:"version"`
	ActorName  *string   `json:"actor_name"`
	Reason     string    `json:"reason"`
	RequestID  *int64    `json:"request_id"`
	SourceFeed *string   `json:"source_feed"`
}

func runChanges(ctx context.Context, r *runner, pos []string) error {
	if len(pos) != 0 {
		return usagef("unexpected arguments: %s", strings.Join(pos, " "))
	}
	format := r.o.format
	if r.o.json {
		format = "json"
	}
	if !slices.Contains([]string{"table", "json", "csv"}, format) {
		return usagef("invalid --format %q", format)
	}
	feed, err := r.oneFeed()
	if err != nil {
		return err
	}
	q := url.Values{"since": {r.o.since}}
	if r.o.until != "" {
		q.Set("until", r.o.until)
	}
	path := "/feeds/" + url.PathEscape(feed) + "/changes"
	if format == "csv" {
		c, err := r.api()
		if err != nil {
			return err
		}
		q.Set("format", "csv")
		raw, err := c.do(ctx, "GET", path, q, nil)
		if err != nil {
			return err
		}
		_, err = r.out.Write(raw)
		return err
	}
	rep, raw, err := fetch[struct {
		Since time.Time `json:"since"`
		Until time.Time `json:"until"`
		Items []change  `json:"items"`
	}](ctx, r, "GET", path, q, nil)
	if err != nil {
		return err
	}
	if format == "json" {
		return r.printJSON(raw)
	}
	counts := map[string]int{}
	for _, c := range rep.Items {
		counts[c.Change]++
	}
	var sum []string
	for _, k := range []string{"approved", "promoted", "rejected", "revoked", "expired"} {
		if counts[k] > 0 {
			sum = append(sum, fmt.Sprintf("%d %s", counts[k], k))
		}
	}
	if len(sum) == 0 {
		sum = []string{"no changes"}
	}
	_, _ = fmt.Fprintf(r.out, "Feed %s, %s to %s: %s\n", feed, rep.Since.UTC().Format(time.RFC3339), rep.Until.UTC().Format(time.RFC3339),
		strings.Join(sum, ", "))
	if len(rep.Items) == 0 {
		return nil
	}
	_, _ = fmt.Fprintln(r.out)
	tw := newTable(r.out)
	row(tw, "AT", "CHANGE", "FORMAT", "PACKAGE", "VERSION", "BY", "REASON", "REQUEST")
	for _, c := range rep.Items {
		by, req, reason := "-", "-", c.Reason
		if c.ActorName != nil {
			by = *c.ActorName
		}
		if c.RequestID != nil {
			req = r.link(*c.RequestID)
		}
		if c.SourceFeed != nil {
			reason = strings.TrimSpace("from " + *c.SourceFeed + "; " + reason)
			reason = strings.TrimSuffix(reason, ";")
		}
		row(tw, c.At.UTC().Format("2006-01-02 15:04"), c.Change, c.Format, c.Package, c.Version, by, dash(clip(oneLine(reason), 80)), req)
	}
	return tw.Flush()
}

// clip shortens s to at most n runes, marking the cut; --format csv or json gives the full text.
func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

// oneLine keeps a table row on one line.
func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }
