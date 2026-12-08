package audit

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"time"
)

// genesis is the prev_hash of the first event (ADR 0005): 32 zero bytes.
var genesis = make([]byte, sha256.Size)

type hashedFields struct {
	Seq     int64           `json:"seq"`
	At      string          `json:"at"`
	Actor   string          `json:"actor"`
	Action  string          `json:"action"`
	Subject string          `json:"subject"`
	Data    json.RawMessage `json:"data"`
}

func formatAt(t time.Time) string {
	return t.UTC().Format(time.RFC3339Nano)
}

func computeHash(prev []byte, f hashedFields) ([]byte, error) {
	canon, err := Canonicalize(f)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	h.Write(prev)
	h.Write(canon)
	return h.Sum(nil), nil
}

func marshalData(d map[string]any) (json.RawMessage, error) {
	if d == nil {
		return json.RawMessage(`{}`), nil
	}
	b, err := json.Marshal(d)
	if err != nil {
		return nil, fmt.Errorf("marshal audit data: %w", err)
	}
	return b, nil
}
