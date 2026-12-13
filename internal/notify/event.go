// Package notify delivers Yardlock events to Slack and generic webhooks through the River queue.
package notify

import (
	"crypto/sha256"
	"encoding/hex"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

const SchemaV1 = "yardlock.event.v1"

// Kinds beyond core's; they travel in core.Notification.Kind.
const (
	KindVersionExpiring   core.NotificationKind = "version.expiring"
	KindSigningKeyChanged core.NotificationKind = "signing_key.changed"
	KindScanFailed        core.NotificationKind = "scan.failed"
	// KindVersionVulnerable: a re-scan found new findings on an approved version above a feed's monitor threshold.
	KindVersionVulnerable core.NotificationKind = "version.vulnerable"
	// KindRequestCompleted is sent once per request when no item is pending: one summary instead of
	// reading every per-item request.decided event.
	KindRequestCompleted core.NotificationKind = "request.completed"
)

const (
	SeverityInfo     = "info"
	SeverityWarning  = "warning"
	SeverityCritical = "critical"
)

// Event is the sink-independent description of something worth telling people about.
// Its JSON form is the yardlock.event.v1 webhook payload.
type Event struct {
	Schema     string                `json:"schema"`
	ID         string                `json:"id"`
	Kind       core.NotificationKind `json:"kind"`
	Severity   string                `json:"severity"`
	OccurredAt time.Time             `json:"occurred_at"`
	Title      string                `json:"title"`
	Package    string                `json:"package,omitempty"`
	Version    string                `json:"version,omitempty"`
	Feeds      []string              `json:"feeds,omitempty"`
	Requester  string                `json:"requester,omitempty"`
	Decider    string                `json:"decider,omitempty"`
	Decision   string                `json:"decision,omitempty"`
	Reason     string                `json:"reason,omitempty"`
	RequestID  core.ID               `json:"request_id,omitempty"`
	VersionID  core.ID               `json:"version_id,omitempty"`
	ExpiresAt  *time.Time            `json:"expires_at,omitempty"`
	Details    map[string]string     `json:"details,omitempty"`
	Items      []EventItem           `json:"items,omitempty"` // request.completed: every item and how it ended
	URL        string                `json:"url,omitempty"`
}

// EventItem is one item of a completed request.
type EventItem struct {
	Package   string `json:"package"`
	Version   string `json:"version"`
	Status    string `json:"status"`               // approved or rejected
	DecidedBy string `json:"decided_by,omitempty"` // "policy", "pipeline" (refused before review) or the person
	Reason    string `json:"reason,omitempty"`
}

func (e Event) Critical() bool { return e.Severity == SeverityCritical }

func eventID(kind core.NotificationKind, subject string, at time.Time, extra string) string {
	h := sha256.Sum256([]byte(string(kind) + "\x00" + subject + "\x00" + at.UTC().Format(time.RFC3339Nano) + "\x00" + extra))
	return hex.EncodeToString(h[:8])
}
