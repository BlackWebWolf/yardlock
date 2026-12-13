package cli

import (
	"context"
	"flag"
	"fmt"
	"strconv"
	"strings"
	"time"
)

type pendingRevocation struct {
	Feed     string    `json:"feed"`
	Deadline time.Time `json:"deadline"`
	Findings []string  `json:"findings"`
}

type acceptedFinding struct {
	Feed       string    `json:"feed"`
	Finding    string    `json:"finding"`
	Reason     string    `json:"reason"`
	AcceptedBy string    `json:"accepted_by"`
	AcceptedAt time.Time `json:"accepted_at"`
}

type versionMonitor struct {
	Findings []struct {
		Feed     string `json:"feed"`
		ID       string `json:"id"`
		Severity string `json:"severity"`
	} `json:"findings"`
	PendingRevocations []pendingRevocation `json:"pending_revocations"`
	Accepted           []acceptedFinding   `json:"accepted"`
}

var acceptRiskSpec = spec{
	name: "accept-risk", summary: "accept the risk of one finding of an approved version in a feed",
	usage: "<version-id> --feed NAME --finding ID --reason TEXT",
	flags: func(o *opts, fs *flag.FlagSet) {
		fs.Var(&o.feeds, "feed", "feed the risk is accepted in (required, once)")
		fs.StringVar(&o.finding, "finding", "", "advisory or rule id, e.g. CVE-2026-1234 (required)")
		fs.StringVar(&o.reason, "reason", "", "why the risk is acceptable (required)")
	},
	run: func(ctx context.Context, r *runner, pos []string) error {
		id, err := idArg(pos, "version-id")
		if err != nil {
			return err
		}
		if len(r.o.feeds) != 1 || strings.TrimSpace(r.o.finding) == "" || strings.TrimSpace(r.o.reason) == "" {
			return usagef("--feed (once), --finding and --reason are required")
		}
		a, raw, err := fetch[acceptedFinding](ctx, r, "POST", "/versions/"+id+"/accepted-findings", nil,
			map[string]string{"feed": r.o.feeds[0], "finding": r.o.finding, "reason": r.o.reason})
		if err != nil {
			return err
		}
		if r.o.json {
			return r.printJSON(raw)
		}
		_, _ = fmt.Fprintf(r.out, "Accepted %s for version %s in %s; any pending revocation for it is cancelled\n", a.Finding, id, a.Feed)
		return nil
	},
}

func (p pendingRevocation) line() string {
	return fmt.Sprintf("revocation pending: revoked %s unless accepted (%s)",
		p.Deadline.UTC().Format(time.RFC3339), strings.Join(p.Findings, ", "))
}

// printMonitor lists pending revocations and accepted findings of approved versions; silent when there are none.
func (r *runner) printMonitor(ctx context.Context, versions map[int64]string) error {
	header := false
	for id, name := range versions {
		m, _, err := fetch[versionMonitor](ctx, r, "GET", "/versions/"+strconv.FormatInt(id, 10)+"/monitor", nil, nil)
		if isNotFound(err) {
			return nil // a server without the monitor
		}
		if err != nil {
			return err
		}
		if len(m.PendingRevocations) == 0 && len(m.Accepted) == 0 {
			continue
		}
		if !header {
			_, _ = fmt.Fprintln(r.out, "\nMonitor (new findings since approval):")
			header = true
		}
		for _, p := range m.PendingRevocations {
			_, _ = fmt.Fprintf(r.out, "  %s in %s: %s\n", name, p.Feed, p.line())
			_, _ = fmt.Fprintf(r.out, "    accept: yardlock accept-risk %d --feed %s --finding ID --reason TEXT\n", id, p.Feed)
		}
		for _, a := range m.Accepted {
			_, _ = fmt.Fprintf(r.out, "  %s in %s: %s accepted by %s: %s\n", name, a.Feed, a.Finding, a.AcceptedBy, a.Reason)
		}
	}
	return nil
}
