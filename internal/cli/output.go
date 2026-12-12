package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"
)

type principal struct {
	Subject string `json:"subject"`
	Display string `json:"display"`
	Kind    string `json:"kind"`
}

type feedApproval struct {
	Feed         string  `json:"feed"`
	PromotedFrom *string `json:"promoted_from"`
	Active       bool    `json:"active"`
	ApprovedAt   string  `json:"approved_at"`
}

type scanSummary struct {
	Scanner     string `json:"scanner"`
	Status      string `json:"status"`
	Summary     string `json:"summary"`
	Findings    int    `json:"findings"`
	MaxSeverity string `json:"max_severity"`
}

type version struct {
	ID        int64          `json:"id"`
	Format    string         `json:"format"`
	Package   string         `json:"package"`
	Version   string         `json:"version"`
	Digest    *string        `json:"digest"`
	State     string         `json:"state"`
	ExpiresAt *time.Time     `json:"expires_at"`
	Feeds     []feedApproval `json:"feeds"`
	Aliases   []string       `json:"aliases"`
	Scan      *scanSummary   `json:"scan"`
}

type outcome struct {
	Kind    string     `json:"kind"`
	Until   *time.Time `json:"until"`
	Reasons []string   `json:"reasons"`
}

type requestItem struct {
	ID      int64    `json:"id"`
	Status  string   `json:"status"`
	Version version  `json:"version"`
	Outcome *outcome `json:"outcome"`
}

type finding struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Location string `json:"location"`
}

type scanVerdict struct {
	VersionID int64     `json:"version_id"`
	Scanner   string    `json:"scanner"`
	Status    string    `json:"status"`
	Summary   string    `json:"summary"`
	Findings  []finding `json:"findings"`
}

type decision struct {
	ID        int64      `json:"id"`
	VersionID int64      `json:"version_id"`
	Kind      string     `json:"kind"`
	Decider   principal  `json:"decider"`
	Feeds     []string   `json:"feeds"`
	Source    *string    `json:"source_feed"`
	Reason    string     `json:"reason"`
	ExpiresAt *time.Time `json:"expires_at"`
}

type outcomeSummary struct {
	State    string `json:"state"`
	Total    int    `json:"total"`
	Approved int    `json:"approved"`
}

type request struct {
	ID        int64           `json:"id"`
	Requester principal       `json:"requester"`
	Reason    string          `json:"reason"`
	Feeds     []string        `json:"feeds"`
	Status    string          `json:"status"`
	Outcome   *outcomeSummary `json:"outcome_summary"`
	Items     []requestItem   `json:"items"`
	Scans     []scanVerdict   `json:"scans"`
}

// outcome is what the request means for the requester; the lifecycle status only when the server sends no summary.
func (rq request) outcome() string {
	o := rq.Outcome
	switch {
	case o == nil:
		return rq.Status
	case o.State == "partly_approved":
		return fmt.Sprintf("partly approved: %d of %d", o.Approved, o.Total)
	default:
		return strings.ReplaceAll(o.State, "_", " ")
	}
}

type page[T any] struct {
	Items      []T    `json:"items"`
	NextCursor string `json:"next_cursor"`
}

type me struct {
	Subject       string   `json:"subject"`
	Display       string   `json:"display"`
	Kind          string   `json:"kind"`
	Groups        []string `json:"groups"`
	ApproverFeeds []string `json:"approver_feeds"`
}

func (r *runner) printJSON(v any) error {
	var buf bytes.Buffer
	switch x := v.(type) {
	case json.RawMessage:
		if err := json.Indent(&buf, x, "", "  "); err != nil {
			return err
		}
		buf.WriteByte('\n')
	default:
		enc := json.NewEncoder(&buf)
		enc.SetIndent("", "  ")
		if err := enc.Encode(v); err != nil {
			return err
		}
	}
	_, err := r.out.Write(buf.Bytes())
	return err
}

func newTable(w io.Writer) *tabwriter.Writer { return tabwriter.NewWriter(w, 0, 4, 2, ' ', 0) }

func row(tw *tabwriter.Writer, cols ...any) {
	parts := make([]string, len(cols))
	for i, c := range cols {
		parts[i] = fmt.Sprint(c)
	}
	_, _ = fmt.Fprintln(tw, strings.Join(parts, "\t"))
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func activeFeeds(v version) string {
	var names []string
	for _, f := range v.Feeds {
		if f.Active {
			names = append(names, f.Feed)
		}
	}
	return dash(strings.Join(names, ","))
}

func (r *runner) printItems(rq request) {
	tw := newTable(r.out)
	row(tw, "ITEM", "FORMAT", "PACKAGE", "VERSION", "STATUS", "STATE", "OUTCOME", "FEEDS")
	for _, it := range rq.Items {
		oc := "-"
		if it.Outcome != nil {
			oc = it.Outcome.Kind
			if len(it.Outcome.Reasons) > 0 {
				oc += ": " + strings.Join(it.Outcome.Reasons, "; ")
			}
		}
		row(tw, it.ID, it.Version.Format, it.Version.Package, it.Version.Version, it.Status, it.Version.State, oc, activeFeeds(it.Version))
	}
	_ = tw.Flush()
}

func (r *runner) link(id int64) string {
	return fmt.Sprintf("%s/requests/%d", strings.TrimRight(r.o.url, "/"), id)
}
