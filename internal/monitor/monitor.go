// Package monitor decides what a re-scan of an approved version does in each feed that serves it: which findings
// are new since the approval there, who is told, and which approvals are revoked (feed setting `monitor`).
package monitor

import (
	"slices"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// FeedApproval is one active approval of the version, with the feed's settings and its live mode.
type FeedApproval struct {
	Feed       core.Feed
	ApprovedAt time.Time
	Shadow     bool
}

// Key names a finding in one feed.
type Key struct {
	FeedID  core.ID
	Finding string
}

// Input is one trusted scan run of a version and what the monitor already knows about it.
type Input struct {
	Version core.Version
	RunID   int64
	Run     core.ScanVerdict
	// History holds the version's trusted verdicts; those finished at or before an approval are its baseline.
	History  []core.ScanVerdict
	Feeds    []FeedApproval
	Known    []core.MonitorFinding
	Accepted map[Key]bool
	Now      time.Time
}

// Alert is what one feed is told about a run: the findings that crossed a threshold now.
type Alert struct {
	Version  core.Version
	Feed     core.Feed
	Shadow   bool
	Findings []core.MonitorFinding
	// RevokeDueAt is the earliest revocation this run scheduled; nil = none. Equal to now when revoke_after is 0.
	RevokeDueAt *time.Time
	// WouldRevoke: a shadow feed's revoke_at was met; nothing is revoked.
	WouldRevoke bool
}

// Action is the alert's headline: revoke, revoke_pending, would_revoke or notify.
func (a Alert) Action() string {
	switch {
	case a.RevokeDueAt != nil && a.Feed.Monitor.RevokeAfter == 0:
		return "revoke"
	case a.RevokeDueAt != nil:
		return "revoke_pending"
	case a.WouldRevoke:
		return "would_revoke"
	}
	return "notify"
}

// Result lists the monitor rows to insert or update and the alerts to send.
type Result struct {
	Upserts []core.MonitorFinding
	Alerts  []Alert
}

// Assess compares the run with each feed's baseline: a finding is new in a feed when no trusted verdict that
// finished at or before the approval there reported its id. New findings become monitor rows (one per feed and
// id); the feed's thresholds then decide, once per row, whether to notify, schedule a revocation or, in shadow
// mode, report that it would revoke. Accepted findings are recorded but never acted on.
func Assess(in Input) Result {
	var out Result
	found := worstByID(in.Run.Findings)
	if len(found) == 0 {
		return out
	}
	known := map[Key]core.MonitorFinding{}
	for _, k := range in.Known {
		known[Key{k.FeedID, k.ID}] = k
	}
	for _, fa := range in.Feeds {
		if !in.Run.FinishedAt.After(fa.ApprovedAt) {
			continue
		}
		base := baseline(in.History, fa.ApprovedAt)
		m := fa.Feed.Monitor
		alert := Alert{Version: in.Version, Feed: fa.Feed, Shadow: fa.Shadow}
		for _, f := range found {
			if base[f.ID] {
				continue
			}
			key := Key{fa.Feed.ID, f.ID}
			row, seen := known[key]
			changed := !seen
			if !seen {
				row = core.MonitorFinding{VersionID: in.Version.ID, FeedID: fa.Feed.ID, Feed: fa.Feed.Name, ID: f.ID,
					Severity: f.Severity, Title: f.Title, FirstSeenAt: in.Run.FinishedAt, ScanRunID: in.RunID}
			} else if f.Severity > row.Severity {
				row.Severity, row.Title, changed = f.Severity, f.Title, true
			}
			act := false
			if !in.Accepted[key] {
				now := in.Now
				if row.NotifiedAt == nil && m.Notifies(row.Severity) {
					act = true
				}
				if m.Revokes(row.Severity) && row.RevokedAt == nil && row.RevokeDueAt == nil {
					switch {
					case !fa.Shadow:
						due := now.Add(m.RevokeAfter)
						row.RevokeDueAt, act = &due, true
						if alert.RevokeDueAt == nil || due.Before(*alert.RevokeDueAt) {
							alert.RevokeDueAt = &due
						}
					case row.WouldRevokeAt == nil:
						row.WouldRevokeAt, act, alert.WouldRevoke = &now, true, true
					}
				}
				if act {
					row.NotifiedAt, changed = &now, true
				}
			}
			if changed {
				out.Upserts = append(out.Upserts, row)
			}
			if act {
				alert.Findings = append(alert.Findings, row)
			}
		}
		if len(alert.Findings) > 0 {
			out.Alerts = append(out.Alerts, alert)
		}
	}
	return out
}

// worstByID keeps one finding per id, at its highest severity, in first-seen order.
func worstByID(fs []core.Finding) []core.Finding {
	var out []core.Finding
	at := map[string]int{}
	for _, f := range fs {
		if f.ID == "" {
			continue
		}
		if i, ok := at[f.ID]; ok {
			if f.Severity > out[i].Severity {
				out[i] = f
			}
			continue
		}
		at[f.ID] = len(out)
		out = append(out, f)
	}
	return out
}

func baseline(history []core.ScanVerdict, approvedAt time.Time) map[string]bool {
	out := map[string]bool{}
	for _, v := range history {
		if v.FinishedAt.After(approvedAt) {
			continue
		}
		for _, f := range v.Findings {
			out[f.ID] = true
		}
	}
	return out
}

// Due is a feed approval whose scheduled revocation has come.
type Due struct {
	VersionID core.ID
	FeedID    core.ID
	Feed      string
	Findings  []core.MonitorFinding
}

// Revocable keeps the dues the feed still revokes: enforce mode and a finding at or above its revoke_at.
// The others are returned as cancelled (the feed went to shadow or its threshold changed since).
func Revocable(dues []Due, feeds map[core.ID]core.Feed, shadow func(core.Feed) bool) (revoke, cancel []Due) {
	for _, d := range dues {
		f, ok := feeds[d.FeedID]
		if ok && !shadow(f) && slices.ContainsFunc(d.Findings, func(x core.MonitorFinding) bool { return f.Monitor.Revokes(x.Severity) }) {
			revoke = append(revoke, d)
		} else {
			cancel = append(cancel, d)
		}
	}
	return revoke, cancel
}
