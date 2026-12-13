package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

var whySpec = spec{
	name:    "why",
	summary: "explain why a version is or is not installable, and how to request it",
	usage:   "<format> <name> <version> [--feed NAME ...] [--exit-code] [--wait[=DURATION]]",
	flags: func(o *opts, fs *flag.FlagSet) {
		fs.Var(&o.feeds, "feed", "feed to check (repeatable; default $YARDLOCK_FEED)")
		decisionFlags(o, fs)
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
	var p preflight
	var raw json.RawMessage
	var err error
	get := func(ctx context.Context) (bool, error) {
		p, raw, err = fetch[preflight](ctx, r, "GET", "/packages/"+format+"/"+url.PathEscape(name)+"/versions/resolve", q, nil)
		if isNotFound(err) {
			p, raw, err = preflight{CanRequest: true}, nil, nil
		}
		return err == nil && !slices.Contains(p.feedStates(feeds), "pending"), err
	}
	if r.o.wait.on {
		err = r.poll(ctx, get)
	} else {
		_, err = get(ctx)
	}
	timedOut := errors.Is(err, errWaitTimeout)
	if err != nil && !timedOut {
		return err
	}
	if err := r.printWhy(ctx, p, raw, feeds, format, name, ver); err != nil {
		return err
	}
	switch {
	case timedOut:
		return r.waitTimeout(format + " " + name + " " + ver)
	case r.o.exitCode:
		if code := feedStatesExit(p.feedStates(feeds)); code != ExitOK {
			return exitError{code}
		}
	}
	return nil
}

// feedStates lists the state of the version in each asked feed, "unknown" where the server sent none.
func (p preflight) feedStates(feeds []string) []string {
	out := make([]string, 0, len(feeds))
	for _, feed := range feeds {
		s := "unknown"
		for _, f := range p.Feeds {
			if f.Feed == feed {
				s = f.State
			}
		}
		out = append(out, s)
	}
	return out
}

func (r *runner) printWhy(ctx context.Context, p preflight, raw json.RawMessage, feeds []string, format, name, ver string) error {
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
		if pr := f.PendingRevocation; pr != nil {
			_, _ = fmt.Fprintf(r.out, "  A re-scan found new findings: %s\n",
				pendingRevocation{Deadline: pr.Deadline, Findings: pr.Findings}.line())
			if p.Resolved != nil {
				_, _ = fmt.Fprintf(r.out, "  An approver of %s may accept them: yardlock accept-risk %d --feed %s --finding ID --reason TEXT\n",
					f.Feed, p.Resolved.ID, f.Feed)
			}
		}
		if len(f.AcceptedFindings) > 0 {
			_, _ = fmt.Fprintf(r.out, "  Accepted findings: %s\n", strings.Join(f.AcceptedFindings, ", "))
		}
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
