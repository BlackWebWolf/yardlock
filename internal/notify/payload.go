package notify

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	HeaderSignature = "X-Yardlock-Signature"
	HeaderTimestamp = "X-Yardlock-Timestamp"
	// DefaultReplayWindow is the suggested tolerance for VerifySignature.
	DefaultReplayWindow = 5 * time.Minute
)

var ErrBadSignature = errors.New("notify: bad signature")

// Sign returns "sha256=<hex>" over "<unix timestamp>.<body>", so the timestamp header cannot be swapped.
func Sign(secret string, ts time.Time, body []byte) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(strconv.FormatInt(ts.Unix(), 10) + "."))
	m.Write(body)
	return "sha256=" + hex.EncodeToString(m.Sum(nil))
}

// VerifySignature is the receiver-side check: constant-time compare plus a replay window.
func VerifySignature(secret, sigHeader, tsHeader string, body []byte, now time.Time, window time.Duration) error {
	sec, err := strconv.ParseInt(tsHeader, 10, 64)
	if err != nil {
		return fmt.Errorf("%w: timestamp", ErrBadSignature)
	}
	ts := time.Unix(sec, 0)
	if d := now.Sub(ts); d > window || d < -window {
		return fmt.Errorf("%w: timestamp outside replay window", ErrBadSignature)
	}
	if !hmac.Equal([]byte(sigHeader), []byte(Sign(secret, ts, body))) {
		return ErrBadSignature
	}
	return nil
}

func webhookBody(e Event) ([]byte, error) { return json.Marshal(e) }

type block map[string]any

func slackEmoji(sev string) string {
	switch sev {
	case SeverityCritical:
		return ":rotating_light:"
	case SeverityWarning:
		return ":warning:"
	}
	return ":information_source:"
}

func slackEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

func field(label, value string) block {
	return block{"type": "mrkdwn", "text": "*" + label + "*\n" + slackEscape(value)}
}

func slackPayload(e Event) ([]byte, error) {
	title := slackEmoji(e.Severity) + " " + e.Title
	if e.Critical() {
		title = ":rotating_light: CRITICAL: " + e.Title
	}
	blocks := []block{{"type": "header", "text": block{"type": "plain_text", "text": title, "emoji": true}}}

	var fields []block
	if e.Package != "" {
		pv := e.Package
		if e.Version != "" {
			pv += "@" + e.Version
		}
		fields = append(fields, field("Package", pv))
	}
	if len(e.Feeds) > 0 {
		fields = append(fields, field("Feeds", strings.Join(e.Feeds, ", ")))
	}
	if e.Requester != "" {
		fields = append(fields, field("Requester", e.Requester))
	}
	if e.Decider != "" {
		fields = append(fields, field("Decider", e.Decider))
	}
	if e.ExpiresAt != nil {
		fields = append(fields, field("Expires", e.ExpiresAt.UTC().Format(time.RFC3339)))
	}
	if len(fields) > 0 {
		blocks = append(blocks, block{"type": "section", "fields": fields})
	}
	if e.Reason != "" {
		blocks = append(blocks, block{"type": "section", "text": block{"type": "mrkdwn", "text": slackEscape(e.Reason)}})
	}
	if len(e.Details) > 0 {
		var sb strings.Builder
		for _, k := range slices.Sorted(maps.Keys(e.Details)) {
			sb.WriteString("*" + k + "*: `" + strings.ReplaceAll(e.Details[k], "`", "'") + "`\n")
		}
		blocks = append(blocks, block{"type": "section", "text": block{"type": "mrkdwn", "text": strings.TrimRight(slackEscape(sb.String()), "\n")}})
	}
	if e.URL != "" {
		blocks = append(blocks, block{"type": "actions", "elements": []block{{
			"type": "button", "text": block{"type": "plain_text", "text": "Open in Yardlock"}, "url": e.URL,
		}}})
	}
	blocks = append(blocks, block{"type": "context", "elements": []block{{
		"type": "mrkdwn", "text": e.Severity + " | " + string(e.Kind) + " | " + e.OccurredAt.UTC().Format(time.RFC3339),
	}}})

	return json.Marshal(block{"text": title, "blocks": blocks})
}
