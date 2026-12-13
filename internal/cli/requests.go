package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
	"github.com/BlackWebWolf/yardlock/internal/lockfile"
)

var requestSpec = spec{
	name:    "request",
	summary: "request approval of a lockfile, Dockerfile or single package",
	usage:   "<file> [--feed prod] [--target staging] --reason TEXT\n       yardlock request pkg <format> <name> <version> [--feed prod] [--target staging] --reason TEXT",
	flags: func(o *opts, fs *flag.FlagSet) {
		fs.Var(&o.feeds, "feed", "feed whose promotion chain the request follows (repeatable); default target = end of that chain")
		fs.StringVar(&o.target, "target", "", "last feed to reach, e.g. staging for staging-only tools (default: end of the chain)")
		fs.StringVar(&o.reason, "reason", "", "justification (required)")
		decisionFlags(o, fs)
	},
	run: runRequest,
}

func runRequest(ctx context.Context, r *runner, pos []string) error {
	if (len(r.o.feeds) == 0 && r.o.target == "") || strings.TrimSpace(r.o.reason) == "" {
		return usagef("--feed or --target, and --reason are required")
	}
	feeds := r.o.feeds
	if len(feeds) == 0 {
		feeds = stringList{r.o.target}
	}
	var items []lockfile.Item
	switch {
	case len(pos) == 4 && pos[0] == "pkg":
		items = []lockfile.Item{{Format: core.Format(pos[1]), Package: pos[2], Version: pos[3]}}
	case len(pos) == 1:
		f, err := os.Open(pos[0])
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		var warns []lockfile.Warning
		if items, warns, err = lockfile.Parse(pos[0], f); err != nil {
			return err
		}
		for _, w := range warns {
			_, _ = fmt.Fprintln(r.errw, "warning:", w)
		}
		if len(items) == 0 {
			return fmt.Errorf("%w: no requestable entries in %s", core.ErrInvalid, pos[0])
		}
	default:
		return usagef("expected <file> or pkg <format> <name> <version>")
	}
	items, err := r.upstreamImages(ctx, items)
	if err != nil {
		return err
	}
	var created []request
	var raws []any
	var failure error
	for len(items) > 0 {
		n := min(len(items), lockfile.MaxItems)
		body, err := lockfile.ToCreateRequest(items[:n], feeds, r.o.reason)
		if err != nil {
			failure = err
			break
		}
		body.Target = r.o.target
		rq, raw, err := fetch[request](ctx, r, "POST", "/requests", nil, body)
		if err != nil {
			failure = err
			break
		}
		created, raws = append(created, rq), append(raws, raw)
		items = items[n:]
	}
	var waitErr error
	if failure == nil && r.o.wait.on {
		waitErr = r.waitRequests(ctx, created, raws)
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
	if failure != nil && len(created) > 0 {
		return fmt.Errorf("%w (%d request(s) were created before the failure)", failure, len(created))
	}
	if failure != nil {
		return failure
	}
	if errors.Is(waitErr, errWaitTimeout) {
		return r.waitTimeout("request")
	}
	if waitErr != nil {
		return waitErr
	}
	if r.o.exitCode {
		if code := requestsExit(created); code != ExitOK {
			return exitError{code}
		}
	}
	return nil
}

// waitRequests polls each created request until it is decided, replacing its entry in created and raws.
func (r *runner) waitRequests(ctx context.Context, created []request, raws []any) error {
	for i := range created {
		last := ""
		err := r.poll(ctx, func(ctx context.Context) (bool, error) {
			rq, raw, err := fetch[request](ctx, r, "GET", fmt.Sprintf("/requests/%d", created[i].ID), nil, nil)
			if err != nil {
				return false, err
			}
			created[i], raws[i] = rq, raw
			if s := rq.outcome(); rq.pending() && s != last {
				_, _ = fmt.Fprintf(r.errw, "waiting for request %d (%s)\n", rq.ID, s)
				last = s
			}
			return !rq.pending(), nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// upstreamImages maps OCI names to their upstream names: Docker Hub short names are expanded, and a
// name already rewritten to this server (<--url host>/<feed>/<repository>) loses the host and the feed.
func (r *runner) upstreamImages(ctx context.Context, items []lockfile.Item) ([]lockfile.Item, error) {
	var hosts []string
	if u, err := url.Parse(r.o.url); err == nil && u.Host != "" {
		hosts = []string{u.Host}
	}
	var isFeed func(string) bool
	if len(hosts) > 0 && slices.ContainsFunc(items, func(it lockfile.Item) bool {
		return it.Format == core.FormatOCI && strings.HasPrefix(strings.ToLower(it.Package), strings.ToLower(hosts[0])+"/")
	}) {
		feeds, _, err := fetch[struct {
			Items []struct {
				Name string `json:"name"`
			} `json:"items"`
		}](ctx, r, "GET", "/feeds", nil, nil)
		if err != nil {
			return nil, err
		}
		names := map[string]bool{}
		for _, f := range feeds.Items {
			names[f.Name] = true
		}
		isFeed = func(name string) bool { return names[name] }
	}
	return lockfile.StripOwnRegistry(items, hosts, isFeed), nil
}

var statusSpec = spec{
	name: "status", summary: "show a request with per-item outcome and scan summary",
	usage: "<request-id> [--findings] [--exit-code] [--wait[=DURATION]]",
	flags: func(o *opts, fs *flag.FlagSet) {
		fs.BoolVar(&o.findings, "findings", false, "list every scan finding (check, rule, severity, location, title)")
		decisionFlags(o, fs)
	},
	run: func(ctx context.Context, r *runner, pos []string) error {
		id, err := idArg(pos, "request-id")
		if err != nil {
			return err
		}
		var rq request
		var raw json.RawMessage
		get := func(ctx context.Context) (bool, error) {
			rq, raw, err = fetch[request](ctx, r, "GET", "/requests/"+id, nil, nil)
			return err == nil && !rq.pending(), err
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
		if err := r.printStatus(rq, raw); err != nil {
			return err
		}
		if !r.o.json {
			approved := map[int64]string{}
			for _, it := range rq.Items {
				if it.Version.State == "approved" {
					approved[it.Version.ID] = it.Version.Package + "@" + it.Version.Version
				}
			}
			if err := r.printMonitor(ctx, approved); err != nil {
				return err
			}
		}
		switch {
		case timedOut:
			return r.waitTimeout("request " + id)
		case r.o.exitCode:
			if code := requestsExit([]request{rq}); code != ExitOK {
				return exitError{code}
			}
		}
		return nil
	},
}

func (r *runner) printStatus(rq request, raw json.RawMessage) error {
	if r.o.json {
		return r.printJSON(raw)
	}
	_, _ = fmt.Fprintf(r.out, "Request %d  %s  chain=%s  requester=%s\n", rq.ID, rq.outcome(), rq.chain(), rq.Requester.Subject)
	if rq.Reason != "" {
		_, _ = fmt.Fprintf(r.out, "Reason: %s\n", rq.Reason)
	}
	_, _ = fmt.Fprintf(r.out, "Link: %s\n\n", r.link(rq.ID))
	r.printItems(rq)
	r.printChains(rq)
	if len(rq.Scans) == 0 {
		return nil
	}
	names := map[int64]string{}
	for _, it := range rq.Items {
		names[it.Version.ID] = it.Version.Package + "@" + it.Version.Version
	}
	_, _ = fmt.Fprintln(r.out)
	tw := newTable(r.out)
	row(tw, "SCAN OF", "SCANNER", "RESULT", "FINDINGS", "SUMMARY")
	for _, s := range rq.Scans {
		row(tw, dash(names[s.VersionID]), s.Scanner, s.Status, len(s.Findings), dash(s.Summary))
	}
	if err := tw.Flush(); err != nil || !r.o.findings {
		return err
	}
	_, _ = fmt.Fprintln(r.out)
	tw = newTable(r.out)
	row(tw, "FINDING IN", "CHECK", "RULE", "SEVERITY", "LOCATION", "TITLE")
	n := 0
	for _, s := range rq.Scans {
		for _, f := range s.Findings {
			row(tw, dash(names[s.VersionID]), s.Scanner, dash(f.ID), dash(f.Severity), dash(f.Location), dash(f.Title))
			n++
		}
	}
	if n == 0 {
		_, _ = fmt.Fprintln(r.out, "No findings.")
		return nil
	}
	return tw.Flush()
}

var approveSpec = decideSpec("approve", "approve a request's items")
var rejectSpec = decideSpec("reject", "reject a request's items")

func decideSpec(kind, summary string) spec {
	usage := "<request-id> [--item ID ...] --reason TEXT [--feed NAME ...]"
	if kind == "approve" {
		usage += " [--expires 30d] [--override-scans]"
	}
	return spec{name: kind, summary: summary, usage: usage,
		flags: func(o *opts, fs *flag.FlagSet) {
			fs.Var(&o.items, "item", "request item id (repeatable; default all undecided)")
			fs.Var(&o.feeds, "feed", "limit to these feeds of the request, e.g. the chain step you approve (repeatable)")
			fs.StringVar(&o.reason, "reason", "", "decision reason (required)")
			if kind == "approve" {
				fs.StringVar(&o.expires, "expires", "", "global expiry: 30d, 12w, 720h, RFC 3339 or YYYY-MM-DD")
				fs.BoolVar(&o.overrideScans, "override-scans", false, "approve even though no check has reported on the version (recorded in the audit log)")
			}
		},
		run: func(ctx context.Context, r *runner, pos []string) error {
			id, err := idArg(pos, "request-id")
			if err != nil {
				return err
			}
			if strings.TrimSpace(r.o.reason) == "" {
				return usagef("--reason is required")
			}
			body := map[string]any{"kind": kind, "reason": r.o.reason}
			if len(r.o.items) > 0 {
				ids := make([]int64, 0, len(r.o.items))
				for _, s := range r.o.items {
					n, err := strconv.ParseInt(s, 10, 64)
					if err != nil || n < 1 {
						return usagef("invalid --item %q", s)
					}
					ids = append(ids, n)
				}
				body["item_ids"] = ids
			}
			if len(r.o.feeds) > 0 {
				body["feeds"] = r.o.feeds
			}
			if r.o.overrideScans {
				body["override_scans"] = true
			}
			if r.o.expires != "" {
				t, err := parseExpiry(r.o.expires, r.env.Now())
				if err != nil {
					return err
				}
				body["expires_at"] = t.UTC().Format(time.RFC3339)
			}
			rq, raw, err := fetch[request](ctx, r, "POST", "/requests/"+id+"/decision", nil, body)
			if err != nil {
				return err
			}
			if r.o.json {
				return r.printJSON(raw)
			}
			_, _ = fmt.Fprintf(r.out, "Request %d  %s\n\n", rq.ID, rq.outcome())
			r.printItems(rq)
			return nil
		}}
}

var promoteSpec = spec{
	name: "promote", summary: "promote an approved version into the next feed",
	usage: "<version-id> --to FEED [--reason TEXT]\n       yardlock promote --format FORMAT --package NAME --version VERSION --to FEED [--reason TEXT]",
	flags: func(o *opts, fs *flag.FlagSet) {
		fs.StringVar(&o.to, "to", "", "target feed (required)")
		fs.StringVar(&o.reason, "reason", "", "reason")
		fs.StringVar(&o.format, "format", "", "package format, with --package and --version instead of a version id")
		fs.StringVar(&o.pkg, "package", "", "package name")
		fs.StringVar(&o.ver, "version", "", "version, OCI digest or tag")
	},
	run: func(ctx context.Context, r *runner, pos []string) error {
		if r.o.to == "" {
			return usagef("--to is required")
		}
		id, err := r.promoteTarget(ctx, pos)
		if err != nil {
			return err
		}
		body := map[string]string{"feed": r.o.to}
		if r.o.reason != "" {
			body["reason"] = r.o.reason
		}
		d, raw, err := fetch[decision](ctx, r, "POST", "/versions/"+id+"/promote", nil, body)
		if err != nil {
			return err
		}
		if r.o.json {
			return r.printJSON(raw)
		}
		if d.Kind != string(core.DecisionPromotion) {
			var req request
			if err := json.Unmarshal(raw, &req); err != nil {
				return fmt.Errorf("promote: malformed response: %w", err)
			}
			_, _ = fmt.Fprintf(r.out, "Promotion of version %s to %s needs review: filed request %d\n", id, r.o.to, req.ID)
			return nil
		}
		src := "-"
		if d.Source != nil {
			src = *d.Source
		}
		_, _ = fmt.Fprintf(r.out, "Promoted version %d from %s to %s (decision %d)\n", d.VersionID, src, strings.Join(d.Feeds, ","), d.ID)
		return nil
	},
}

type resolvedVersion struct {
	Resolved *struct {
		ID int64 `json:"id"`
	} `json:"resolved"`
}

// promoteTarget is the version id from the argument, or resolved from --format/--package/--version.
func (r *runner) promoteTarget(ctx context.Context, pos []string) (string, error) {
	byName := r.o.format != "" || r.o.pkg != "" || r.o.ver != ""
	if !byName {
		return idArg(pos, "version-id")
	}
	if len(pos) != 0 || r.o.format == "" || r.o.pkg == "" || r.o.ver == "" {
		return "", usagef("give either <version-id> or all of --format, --package and --version")
	}
	if !core.Format(r.o.format).Valid() {
		return "", usagef("unknown format %q", r.o.format)
	}
	res, _, err := fetch[resolvedVersion](ctx, r, "GET", "/packages/"+r.o.format+"/"+url.PathEscape(r.o.pkg)+"/versions/resolve", url.Values{"version": {r.o.ver}}, nil)
	if err != nil {
		return "", err
	}
	if res.Resolved == nil {
		return "", &APIError{Status: http.StatusNotFound, Code: "not_found", Message: fmt.Sprintf("%s %s %s is not in the catalog", r.o.format, r.o.pkg, r.o.ver)}
	}
	return strconv.FormatInt(res.Resolved.ID, 10), nil
}

var revokeSpec = spec{
	name: "revoke", summary: "revoke an approved version in all feeds", usage: "<version-id> --reason TEXT",
	flags: func(o *opts, fs *flag.FlagSet) { fs.StringVar(&o.reason, "reason", "", "reason (required)") },
	run: func(ctx context.Context, r *runner, pos []string) error {
		id, err := idArg(pos, "version-id")
		if err != nil {
			return err
		}
		if strings.TrimSpace(r.o.reason) == "" {
			return usagef("--reason is required")
		}
		v, raw, err := fetch[version](ctx, r, "POST", "/versions/"+id+"/revoke", nil, map[string]string{"reason": r.o.reason})
		if err != nil {
			return err
		}
		if r.o.json {
			return r.printJSON(raw)
		}
		_, _ = fmt.Fprintf(r.out, "Revoked %s %s@%s (version %d)\n", v.Format, v.Package, v.Version, v.ID)
		return nil
	},
}

var meSpec = spec{
	name: "me", summary: "show the authenticated principal", usage: "",
	run: func(ctx context.Context, r *runner, pos []string) error {
		if len(pos) != 0 {
			return usagef("unexpected arguments")
		}
		m, raw, err := fetch[me](ctx, r, "GET", "/me", nil, nil)
		if err != nil {
			return err
		}
		if r.o.json {
			return r.printJSON(raw)
		}
		tw := newTable(r.out)
		row(tw, "Subject:", m.Subject)
		row(tw, "Display:", dash(m.Display))
		row(tw, "Kind:", m.Kind)
		row(tw, "Groups:", dash(strings.Join(m.Groups, ",")))
		row(tw, "Approver of:", dash(strings.Join(m.ApproverFeeds, ",")))
		return tw.Flush()
	},
}

func idArg(pos []string, what string) (string, error) {
	if len(pos) != 1 {
		return "", usagef("expected exactly one <%s>", what)
	}
	if n, err := strconv.ParseInt(pos[0], 10, 64); err != nil || n < 1 {
		return "", usagef("invalid %s %q", what, pos[0])
	}
	return pos[0], nil
}

// parseExpiry accepts Nd/Nw, Go durations, RFC 3339 and YYYY-MM-DD.
func parseExpiry(s string, now time.Time) (time.Time, error) {
	if n, ok := strings.CutSuffix(s, "d"); ok {
		if d, err := strconv.Atoi(n); err == nil && d > 0 {
			return now.AddDate(0, 0, d), nil
		}
	}
	if n, ok := strings.CutSuffix(s, "w"); ok {
		if w, err := strconv.Atoi(n); err == nil && w > 0 {
			return now.AddDate(0, 0, 7*w), nil
		}
	}
	if d, err := time.ParseDuration(s); err == nil && d > 0 {
		return now.Add(d), nil
	}
	for _, layout := range []string{time.RFC3339, time.DateOnly} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, nil
		}
	}
	return time.Time{}, usagef("invalid --expires %q", s)
}
