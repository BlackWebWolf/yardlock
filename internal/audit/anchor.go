package audit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Anchors are signed checkpoints of the chain head stored outside the database (ADR 0005 addendum).
// A writer with DB access can rewrite rows and recompute every hash so that Verify still passes;
// it cannot change an anchor already written to a write-once sink, and every anchored hash pins all
// rows up to its seq.
const (
	AnchorType   = "yardlock.audit_anchor.v1"
	AnchorPrefix = "audit-anchors/"
	// maxAnchorBytes bounds what a sink may hand back per anchor.
	maxAnchorBytes = 4 << 10
)

// Anchor is one signed head. Signature covers the RFC 8785 JCS of the other fields.
type Anchor struct {
	Type      string `json:"type"`
	Seq       int64  `json:"seq"`
	Hash      string `json:"hash"` // hex SHA-256 of the event at Seq
	At        string `json:"at"`   // RFC 3339 UTC, when the head was read
	KeyID     string `json:"key_id"`
	Signature string `json:"signature,omitempty"` // base64 Ed25519
}

// KeyID is "ed25519:" + hex(SHA-256(pub)[:8]), the same form as scan keys.
func KeyID(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return "ed25519:" + hex.EncodeToString(h[:8])
}

// TrustedKeys parses hex Ed25519 public keys into a key_id map.
func TrustedKeys(hexKeys []string) (map[string]ed25519.PublicKey, error) {
	out := map[string]ed25519.PublicKey{}
	for _, h := range hexKeys {
		b, err := hex.DecodeString(h)
		if err != nil || len(b) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("anchor trusted key %q: not a hex Ed25519 public key", h)
		}
		out[KeyID(b)] = b
	}
	return out, nil
}

func (a Anchor) signingBytes() ([]byte, error) {
	a.Signature = ""
	return Canonicalize(a)
}

// SignAnchor signs the head (seq, hash) read at at.
func SignAnchor(key ed25519.PrivateKey, seq int64, hash []byte, at time.Time) (Anchor, error) {
	a := Anchor{Type: AnchorType, Seq: seq, Hash: hex.EncodeToString(hash), At: at.UTC().Format(time.RFC3339Nano),
		KeyID: KeyID(key.Public().(ed25519.PublicKey))}
	b, err := a.signingBytes()
	if err != nil {
		return Anchor{}, err
	}
	a.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, b))
	return a, nil
}

// ParseAnchor decodes an anchor and verifies its type and signature against trusted.
func ParseAnchor(raw []byte, trusted map[string]ed25519.PublicKey) (Anchor, error) {
	var a Anchor
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return Anchor{}, fmt.Errorf("anchor: %w", err)
	}
	if a.Type != AnchorType || a.Seq < 1 {
		return Anchor{}, fmt.Errorf("anchor: type %q seq %d", a.Type, a.Seq)
	}
	if h, err := hex.DecodeString(a.Hash); err != nil || len(h) != sha256.Size {
		return Anchor{}, fmt.Errorf("anchor seq %d: bad hash", a.Seq)
	}
	pub, ok := trusted[a.KeyID]
	if !ok {
		return Anchor{}, fmt.Errorf("anchor seq %d: untrusted key %s", a.Seq, a.KeyID)
	}
	sig, err := base64.StdEncoding.DecodeString(a.Signature)
	if err != nil {
		return Anchor{}, fmt.Errorf("anchor seq %d: bad signature encoding", a.Seq)
	}
	b, err := a.signingBytes()
	if err != nil {
		return Anchor{}, err
	}
	if !ed25519.Verify(pub, b, sig) {
		return Anchor{}, fmt.Errorf("anchor seq %d: bad signature", a.Seq)
	}
	return a, nil
}

// Name is the anchor's object name below AnchorPrefix; seq-ordered and unique per write.
func (a Anchor) Name() string {
	at, _ := time.Parse(time.RFC3339Nano, a.At)
	return fmt.Sprintf("%020d-%s.json", a.Seq, at.UTC().Format("20060102T150405.000000000Z"))
}

// AnchorStore is the write-once sink for anchors (S3 with Object Lock in production).
type AnchorStore interface {
	PutAnchor(ctx context.Context, name string, body []byte) error
	// ListAnchors returns every stored anchor body.
	ListAnchors(ctx context.Context) ([][]byte, error)
}

// DirAnchors stores anchors as files in a directory (fs blob backend, tests, offline copies).
type DirAnchors string

func (d DirAnchors) PutAnchor(_ context.Context, name string, body []byte) error {
	if err := os.MkdirAll(string(d), 0o750); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(string(d), filepath.Base(name)), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o440)
	if err != nil {
		return err
	}
	_, err = f.Write(body)
	return errors.Join(err, f.Close())
}

func (d DirAnchors) ListAnchors(context.Context) ([][]byte, error) {
	entries, err := os.ReadDir(string(d))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out [][]byte
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			return nil, err
		}
		if info.Size() > maxAnchorBytes {
			return nil, fmt.Errorf("anchor %s: larger than %d bytes", e.Name(), maxAnchorBytes)
		}
		b, err := os.ReadFile(filepath.Join(string(d), e.Name()))
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, nil
}

// LoadAnchors reads and verifies every anchor in s, sorted by seq. Any unreadable, unsigned or
// untrusted anchor is an error: verification fails closed.
func LoadAnchors(ctx context.Context, s AnchorStore, trusted map[string]ed25519.PublicKey) ([]Anchor, error) {
	bodies, err := s.ListAnchors(ctx)
	if err != nil {
		return nil, fmt.Errorf("list anchors: %w", err)
	}
	out := make([]Anchor, 0, len(bodies))
	for _, b := range bodies {
		a, err := ParseAnchor(b, trusted)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Seq < out[j].Seq })
	return out, nil
}

// Head returns the newest seq and hash; seq 0 means the chain is empty.
func (l *Log) Head(ctx context.Context) (int64, []byte, error) {
	var seq int64
	var hash []byte
	err := l.pool.QueryRow(ctx, `SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1`).Scan(&seq, &hash)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil, nil
	}
	if err != nil {
		return 0, nil, fmt.Errorf("audit head: %w", err)
	}
	return seq, hash, nil
}

// AnchorReport summarises VerifyAnchors.
type AnchorReport struct {
	Anchors    int
	AnchoredTo int64 // highest anchored seq
	Head       int64
}

// VerifyAnchors verifies the whole chain and that it still contains every anchored (seq, hash).
// Because each hash covers its predecessor, a match at seq N proves rows 1..N are unchanged even
// if an attacker recomputed the chain; a mismatch or a missing row is a *BrokenError.
func (l *Log) VerifyAnchors(ctx context.Context, anchors []Anchor) (AnchorReport, error) {
	rep := AnchorReport{Anchors: len(anchors)}
	if err := l.Verify(ctx, 1, 0); err != nil {
		return rep, err
	}
	head, _, err := l.Head(ctx)
	if err != nil {
		return rep, err
	}
	rep.Head = head
	for _, a := range anchors {
		var hash []byte
		err := l.pool.QueryRow(ctx, `SELECT hash FROM audit_events WHERE seq = $1`, a.Seq).Scan(&hash)
		if errors.Is(err, pgx.ErrNoRows) {
			return rep, &BrokenError{Seq: a.Seq, Reason: "anchored event missing (anchor " + a.At + "): chain truncated"}
		}
		if err != nil {
			return rep, fmt.Errorf("audit anchor lookup: %w", err)
		}
		if hex.EncodeToString(hash) != a.Hash {
			return rep, &BrokenError{Seq: a.Seq, Reason: "hash differs from anchor " + a.At + ": history rewritten"}
		}
		rep.AnchoredTo = max(rep.AnchoredTo, a.Seq)
	}
	return rep, nil
}

// WriteAnchor checks the chain against the anchors already in s, then signs the current head and
// stores it. It writes nothing when the chain is empty or the newest anchor already covers the head.
func (l *Log) WriteAnchor(ctx context.Context, s AnchorStore, key ed25519.PrivateKey,
	trusted map[string]ed25519.PublicKey, now time.Time,
) (Anchor, bool, error) {
	trusted = withKey(trusted, key)
	anchors, err := LoadAnchors(ctx, s, trusted)
	if err != nil {
		return Anchor{}, false, err
	}
	if _, err := l.VerifyAnchors(ctx, anchors); err != nil {
		return Anchor{}, false, err
	}
	seq, hash, err := l.Head(ctx)
	if err != nil || seq == 0 {
		return Anchor{}, false, err
	}
	if n := len(anchors); n > 0 && anchors[n-1].Seq >= seq {
		return anchors[n-1], false, nil
	}
	a, err := SignAnchor(key, seq, hash, now)
	if err != nil {
		return Anchor{}, false, err
	}
	body, err := json.Marshal(a)
	if err != nil {
		return Anchor{}, false, err
	}
	if err := s.PutAnchor(ctx, a.Name(), body); err != nil {
		return Anchor{}, false, fmt.Errorf("store anchor: %w", err)
	}
	return a, true, nil
}

func withKey(trusted map[string]ed25519.PublicKey, key ed25519.PrivateKey) map[string]ed25519.PublicKey {
	out := make(map[string]ed25519.PublicKey, len(trusted)+1)
	for k, v := range trusted {
		out[k] = v
	}
	pub := key.Public().(ed25519.PublicKey)
	out[KeyID(pub)] = pub
	return out
}
