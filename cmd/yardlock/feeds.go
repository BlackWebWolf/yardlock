package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"

	"go.yaml.in/yaml/v3"

	"github.com/BlackWebWolf/yardlock/internal/app"
	"github.com/BlackWebWolf/yardlock/internal/catalog"
	"github.com/BlackWebWolf/yardlock/internal/config"
	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/feedconfig"
)

const feedsUsage = "usage: yardlock feeds apply --file FILE [--dry-run] [--prune] | yardlock feeds show [--format yaml|json]"

func feedsCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 || (args[0] != "apply" && args[0] != "show") {
		_, _ = fmt.Fprintln(stderr, feedsUsage)
		return 2
	}
	fs := flag.NewFlagSet("feeds "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	file := fs.String("file", "", "feeds file (YAML)")
	dryRun := fs.Bool("dry-run", false, "print the changes without writing them")
	prune := fs.Bool("prune", false, "delete feeds that are not in the file")
	format := fs.String("format", "yaml", "show: yaml or json")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if fs.NArg() != 0 || (args[0] == "apply" && *file == "") || (*format != "yaml" && *format != "json") {
		_, _ = fmt.Fprintln(stderr, feedsUsage)
		return 2
	}
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "feeds:", err)
		return 1
	}
	ctx := context.Background()
	if args[0] == "show" {
		feeds, err := app.FeedsShow(ctx, cfg)
		if err == nil {
			err = writeFeeds(stdout, feeds, *format)
		}
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "feeds show:", err)
			return 1
		}
		return 0
	}
	f, err := feedconfig.Load(*file)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "feeds apply:", err)
		return 1
	}
	plan, err := app.FeedsApply(ctx, cfg, f, catalog.ApplyFeedOptions{Source: "cli", Prune: *prune, DryRun: *dryRun})
	printPlan(stdout, plan, *prune)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "feeds apply:", err)
		if errors.Is(err, catalog.ErrUnlistedFeeds) {
			return 3
		}
		return 1
	}
	switch {
	case len(plan.Changes) == 0:
		_, _ = fmt.Fprintln(stdout, "feeds up to date")
	case *dryRun:
		_, _ = fmt.Fprintf(stdout, "dry run: %d change(s) not applied\n", len(plan.Changes))
	default:
		_, _ = fmt.Fprintf(stdout, "applied %d change(s)\n", len(plan.Changes))
	}
	return 0
}

func printPlan(w io.Writer, plan catalog.FeedPlan, prune bool) {
	for _, ch := range plan.Changes {
		switch ch.Action {
		case "update":
			for _, k := range slices.Sorted(maps.Keys(ch.After)) {
				_, _ = fmt.Fprintf(w, "update %s: %s %v -> %v\n", ch.Feed, k, ch.Before[k], ch.After[k])
			}
		case "create":
			_, _ = fmt.Fprintf(w, "create %s: %v\n", ch.Feed, ch.After)
		case "delete":
			_, _ = fmt.Fprintf(w, "delete %s\n", ch.Feed)
		}
	}
	if !prune {
		for _, n := range plan.Unlisted {
			_, _ = fmt.Fprintf(w, "would remove %s (not in the file; apply with --prune)\n", n)
		}
	}
}

// writeFeeds prints the stored feeds in the feeds-file format.
func writeFeeds(w io.Writer, feeds []core.Feed, format string) error {
	names := map[core.ID]string{}
	for _, f := range feeds {
		names[f.ID] = f.Name
	}
	out := map[string]map[string]any{}
	for _, f := range feeds {
		ttl := "never"
		if f.DefaultApprovalTTL > 0 {
			ttl = feedconfig.FormatDuration(f.DefaultApprovalTTL)
		}
		groups := f.ApproverGroups
		if groups == nil {
			groups = []string{}
		}
		e := map[string]any{"approver_groups": groups, "default_ttl": ttl, "min_release_age": feedconfig.FormatDuration(f.MinReleaseAge)}
		if f.Mode != "" {
			e["mode"] = f.Mode
		}
		if f.PromotesFrom != nil {
			e["promotes_from"] = names[*f.PromotesFrom]
			e["promotion_mode"] = string(f.PromotionMode)
			if f.PromotionMinAge > 0 {
				e["promotion_min_age"] = feedconfig.FormatDuration(f.PromotionMinAge)
			}
		}
		e["monitor"] = map[string]any{"notify_at": core.MonitorLevel(f.Monitor.NotifyAt), "revoke_at": core.MonitorLevel(f.Monitor.RevokeAt),
			"revoke_after": feedconfig.FormatDuration(f.Monitor.RevokeAfter)}
		out[f.Name] = e
	}
	doc := map[string]any{"feeds": out}
	if format == "json" {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(doc)
	}
	enc := yaml.NewEncoder(w)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return err
	}
	return enc.Close()
}
