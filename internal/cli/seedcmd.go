package cli

import (
	"context"
	"flag"
	"fmt"
	"strings"

	"github.com/BlackWebWolf/yardlock/internal/seed"
)

var seedSpec = spec{
	name:    "seed",
	summary: "build a catalog seeding plan from repos, cluster pods and tools (dry run by default)",
	usage:   "--repo DIR [--repo DIR ...] [--kubectl-pods FILE] [--tools FILE] [--target FEED] [--dry-run=true] [--reason TEXT] [--expires 90d]",
	flags: func(o *opts, fs *flag.FlagSet) {
		fs.Var(&o.repos, "repo", "repository directory to scan (repeatable)")
		fs.StringVar(&o.pods, "kubectl-pods", "", "file with `kubectl get pods -A -o json` output")
		fs.StringVar(&o.tools, "tools", "", "yardlock-tools.yaml file")
		fs.BoolVar(&o.dryRun, "dry-run", true, "print the plan only; false creates the seed requests")
		fs.StringVar(&o.reason, "reason", "", "justification (required with --dry-run=false)")
		fs.StringVar(&o.expires, "expires", "", "proposed approval expiry, e.g. 90d")
		fs.StringVar(&o.target, "target", "", "last feed to reach (default: the end of each promotion chain)")
	},
	run: func(ctx context.Context, r *runner, pos []string) error {
		if len(pos) != 0 || (len(r.o.repos) == 0 && r.o.pods == "" && r.o.tools == "") {
			return usagef("give at least one of --repo, --kubectl-pods, --tools")
		}
		if !r.o.dryRun && strings.TrimSpace(r.o.reason) == "" {
			return usagef("--reason is required with --dry-run=false")
		}
		opts := seed.Options{Now: r.env.Now(), Target: r.o.target}
		for _, d := range r.o.repos {
			opts.Repos = append(opts.Repos, seed.Repo{Dir: d})
		}
		if r.o.pods != "" {
			opts.Clusters = []seed.Cluster{{File: r.o.pods}}
		}
		if r.o.tools != "" {
			opts.Tools = &seed.Tools{File: r.o.tools}
		}
		if r.o.expires != "" {
			t, err := parseExpiry(r.o.expires, opts.Now)
			if err != nil {
				return err
			}
			opts.Expiry = t.Sub(opts.Now)
		}
		plan, err := seed.Build(opts)
		if err != nil {
			return err
		}
		if r.o.dryRun {
			if r.o.json {
				return plan.WriteJSON(r.out)
			}
			return plan.WriteMarkdown(r.out)
		}
		batches, err := plan.Batches(r.o.reason)
		if err != nil {
			return err
		}
		if _, err := r.api(); err != nil {
			return err
		}
		var created []request
		var raws []any
		var failure error
		for _, b := range batches {
			rq, raw, err := fetch[request](ctx, r, "POST", "/requests", nil, b.Request)
			if err != nil {
				failure = err
				break
			}
			created, raws = append(created, rq), append(raws, raw)
		}
		if r.o.json {
			if err := r.printJSON(raws); err != nil {
				return err
			}
		} else if len(created) > 0 {
			tw := newTable(r.out)
			row(tw, "REQUEST", "ITEMS", "CHAIN", "STATUS", "LINK")
			for _, rq := range created {
				row(tw, rq.ID, len(rq.Items), rq.chain(), rq.outcome(), r.link(rq.ID))
			}
			_ = tw.Flush()
		}
		if failure != nil {
			return fmt.Errorf("%w (%d of %d seed request(s) created)", failure, len(created), len(batches))
		}
		return nil
	},
}
