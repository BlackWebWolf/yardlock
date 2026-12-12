package cli

import (
	"context"
	"flag"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

var whySpec = spec{
	name:    "why",
	summary: "explain why a version is or is not installable, and how to request it",
	usage:   "<format> <name> <version> [--feed NAME ...]",
	flags: func(o *opts, fs *flag.FlagSet) {
		fs.Var(&o.feeds, "feed", "feed to check (repeatable; default $YARDLOCK_FEED)")
	},
	run: runWhy,
}

func runWhy(ctx context.Context, r *runner, pos []string) error {
	if len(pos) != 3 {
		return usagef("expected <format> <name> <version>")
	}
	format, name, ver := pos[0], pos[1], pos[2]
	if !core.Format(format).Valid() {
		return usagef("unknown format %q (npm, terraform, terraform-module, oci, raw, go, helm)", format)
	}
	feeds := r.o.feeds
	if len(feeds) == 0 && r.env.Getenv("YARDLOCK_FEED") != "" {
		feeds = stringList{r.env.Getenv("YARDLOCK_FEED")}
	}
	if len(feeds) == 0 {
		return usagef("--feed is required (or set YARDLOCK_FEED)")
	}
	q := url.Values{"version": {ver}, "feed": {strings.Join(feeds, ",")}}
	p, raw, err := fetch[preflight](ctx, r, "GET", "/packages/"+format+"/"+url.PathEscape(name)+"/versions/resolve", q, nil)
	if isNotFound(err) {
		p, err = preflight{CanRequest: true}, nil
	}
	if err != nil {
		return err
	}
	if r.o.json && raw != nil {
		return r.printJSON(raw)
	}

	_, _ = fmt.Fprintf(r.out, "%s %s %s\n", format, name, ver)
	switch {
	case !p.Known:
		_, _ = fmt.Fprintln(r.out, "Version: not in the catalog yet (never requested or fetched)")
	case p.Resolved != nil:
		_, _ = fmt.Fprintf(r.out, "Version: %s\n", strings.ReplaceAll(p.Resolved.State, "_", " "))
	}
	if p.Revocation != nil {
		_, _ = fmt.Fprintf(r.out, "Revoked at %s: %s\n", p.Revocation.RevokedAt, dash(p.Revocation.Reason))
	}
	states := map[string]preflightFeed{}
	for _, f := range p.Feeds {
		states[f.Feed] = f
	}
	for _, feed := range feeds {
		f, ok := states[feed]
		if !ok {
			f = preflightFeed{Feed: feed, State: "unknown"}
		}
		_, _ = fmt.Fprintln(r.out)
		if err := r.whyFeed(ctx, p, f, format, name, ver); err != nil {
			return err
		}
	}
	return nil
}

func (r *runner) whyFeed(ctx context.Context, p preflight, f preflightFeed, format, name, ver string) error {
	head := fmt.Sprintf("Feed %s: %s", f.Feed, f.State)
	if f.RequestID != nil {
		head += fmt.Sprintf(" (request %d)", *f.RequestID)
	}
	_, _ = fmt.Fprintln(r.out, head)
	switch f.State {
	case "approved":
		_, _ = fmt.Fprintln(r.out, "  Installable now. If the client still refuses, check its registry or mirror points at this feed.")
		return nil
	case "pending":
		if f.RequestID == nil {
			return nil
		}
		rq, _, err := fetch[request](ctx, r, "GET", fmt.Sprintf("/requests/%d", *f.RequestID), nil, nil)
		if err != nil {
			return err
		}
		var vid int64
		for _, it := range rq.Items {
			if it.Version.Package != name || it.Version.Version != ver || it.Outcome == nil || it.Status != "pending" {
				continue
			}
			vid = it.Version.ID
			oc := strings.ReplaceAll(it.Outcome.Kind, "_", " ")
			if it.Outcome.Until != nil {
				oc += " until " + it.Outcome.Until.UTC().Format(time.RFC3339)
			}
			_, _ = fmt.Fprintf(r.out, "  Outcome: %s\n", oc)
			for _, reason := range it.Outcome.Reasons {
				_, _ = fmt.Fprintf(r.out, "    - %s\n", reason)
			}
		}
		for _, c := range rq.Chains {
			if c.VersionID == vid {
				_, _ = fmt.Fprintf(r.out, "  Chain: %s\n", c.line())
			}
		}
		_, _ = fmt.Fprintf(r.out, "  Waiting for a decision: %s\n", r.link(*f.RequestID))
		return nil
	case "revoked":
		_, _ = fmt.Fprintln(r.out, "  Revoked versions cannot be installed or requested again. Pick another version.")
		return nil
	case "rejected":
		_, _ = fmt.Fprintln(r.out, "  A reviewer rejected this version. Pick another version or request it again with a new reason.")
	case "expired":
		_, _ = fmt.Fprintln(r.out, "  The approval expired. Request it again to renew it.")
	default:
		_, _ = fmt.Fprintln(r.out, "  Not approved in this feed, so the feed does not list it.")
	}
	if !p.CanRequest {
		return nil
	}
	_, _ = fmt.Fprintf(r.out, "  Request it: yardlock request pkg %s %s %s --target %s --reason TEXT\n", format, name, ver, f.Feed)
	_, _ = fmt.Fprintln(r.out, "              (it is decided feed by feed along the promotion chain up to that feed)")
	_, _ = fmt.Fprintf(r.out, "  or open:    %s\n", r.requestFormURL(format, name, ver, f.Feed))
	return nil
}
