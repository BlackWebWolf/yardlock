package core

import (
	"fmt"
	"time"
)

// FeedMonitor is what a feed does when a re-scan finds something new on a version it serves. A level of
// SeverityUnknown is "none": that action is off.
type FeedMonitor struct {
	NotifyAt Severity
	RevokeAt Severity
	// RevokeAfter delays a revocation: approvers are told first and may accept the risk; 0 revokes at once.
	RevokeAfter time.Duration
}

// DefaultFeedMonitor notifies at high and never revokes: auto-revoke breaks builds, so it is opt-in.
func DefaultFeedMonitor() FeedMonitor { return FeedMonitor{NotifyAt: SeverityHigh} }

func (m FeedMonitor) Notifies(s Severity) bool {
	return m.NotifyAt > SeverityUnknown && s >= m.NotifyAt
}

func (m FeedMonitor) Revokes(s Severity) bool { return m.RevokeAt > SeverityUnknown && s >= m.RevokeAt }

// MonitorLevelNone turns a monitor action off.
const MonitorLevelNone = "none"

// ParseMonitorLevel accepts none, low, medium, high and critical.
func ParseMonitorLevel(s string) (Severity, error) {
	switch s {
	case MonitorLevelNone:
		return SeverityUnknown, nil
	case "low", "medium", "high", "critical":
		return ParseSeverity(s)
	}
	return SeverityUnknown, fmt.Errorf("%w: level %q (none, low, medium, high, critical)", ErrInvalid, s)
}

// MonitorLevel is the inverse of ParseMonitorLevel.
func MonitorLevel(s Severity) string {
	if s <= SeverityUnknown {
		return MonitorLevelNone
	}
	return s.String()
}

// MonitorPrincipal decides revocations of approved versions that a re-scan found vulnerable.
var MonitorPrincipal = Principal{Subject: "system:monitor", Display: "monitor", Kind: PrincipalSystem}

// RuleMonitorRevoke names the feed setting that revoked a version.
const RuleMonitorRevoke = "monitor.revoke_at"

// MonitorFinding is an advisory/rule id a re-scan found on a version after its approval in Feed. Each action
// time is set once: the monitor notifies, schedules, revokes or reports a shadow "would revoke" at most once per
// finding and feed.
type MonitorFinding struct {
	VersionID   ID
	FeedID      ID
	Feed        string
	ID          string
	Severity    Severity
	Title       string
	FirstSeenAt time.Time // finish time of the scan run that first reported it
	ScanRunID   int64
	NotifiedAt  *time.Time
	// RevokeDueAt is when the feed approval is revoked unless an approver accepts the finding first.
	RevokeDueAt   *time.Time
	WouldRevokeAt *time.Time // shadow-mode feeds: reported instead of revoking
	RevokedAt     *time.Time
	// Accepted and Pending are filled on read: an approver accepted it; its revocation is still due.
	Accepted bool
	Pending  bool
}

// AcceptedFinding is an approver accepting the risk of one finding of a version in one feed: the monitor neither
// notifies nor revokes for it there, and a pending revocation for it is cancelled.
type AcceptedFinding struct {
	VersionID  ID
	Feed       string
	FindingID  string
	Reason     string
	AcceptedBy string
	AcceptedAt time.Time
}
