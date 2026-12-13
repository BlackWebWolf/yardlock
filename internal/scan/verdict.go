package scan

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/audit"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

var ErrBadSignature = errors.New("scan verdict signature invalid")

// SignedType separates verdict signatures from any other JCS-signed object.
const SignedType = "yardlock.scan_verdict.v1"

type canonFinding struct {
	ID          string `json:"id"`
	Severity    string `json:"severity"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Location    string `json:"location"`
	FixedIn     string `json:"fixed_in"`
	URL         string `json:"url"`
}

type canonVerdict struct {
	Type       string         `json:"type"`
	VersionID  int64          `json:"version_id"`
	Digest     string         `json:"digest"`
	Scanner    string         `json:"scanner"`
	Status     string         `json:"status"`
	Findings   []canonFinding `json:"findings"`
	Summary    string         `json:"summary"`
	StartedAt  string         `json:"started_at"`
	FinishedAt string         `json:"finished_at"`
	KeyID      string         `json:"key_id"`
	SignedAt   string         `json:"signed_at"`
}

func formatTime(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// SigningBytes returns the RFC 8785 JCS bytes the Ed25519 signature covers (ADR 0006).
func SigningBytes(v core.ScanVerdict) ([]byte, error) {
	c := canonVerdict{
		Type:       SignedType,
		VersionID:  int64(v.VersionID),
		Digest:     string(v.Digest),
		Scanner:    v.Scanner,
		Status:     string(v.Status),
		Findings:   make([]canonFinding, 0, len(v.Findings)),
		Summary:    v.Summary,
		StartedAt:  formatTime(v.StartedAt),
		FinishedAt: formatTime(v.FinishedAt),
		KeyID:      v.KeyID,
		SignedAt:   formatTime(v.SignedAt),
	}
	for _, f := range v.Findings {
		c.Findings = append(c.Findings, canonFinding{f.ID, f.Severity.String(), f.Title, f.Description, f.Location, f.FixedIn, f.URL})
	}
	return audit.Canonicalize(c)
}

// KeyID names a scan public key: "ed25519:" + first 8 bytes of SHA-256(pub), hex.
func KeyID(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return "ed25519:" + hex.EncodeToString(h[:8])
}

// SignVerdict binds v to versionID and digest, truncates times to the database's
// microsecond precision so stored verdicts still verify, and signs.
func SignVerdict(priv ed25519.PrivateKey, versionID core.ID, digest core.Digest, v core.ScanVerdict, now time.Time) (core.ScanVerdict, error) {
	v.VersionID, v.Digest = versionID, digest
	v.StartedAt = v.StartedAt.UTC().Truncate(time.Microsecond)
	v.FinishedAt = v.FinishedAt.UTC().Truncate(time.Microsecond)
	v.SignedAt = now.UTC().Truncate(time.Microsecond)
	v.KeyID = KeyID(priv.Public().(ed25519.PublicKey))
	v.Signature = nil
	b, err := SigningBytes(v)
	if err != nil {
		return v, err
	}
	v.Signature = ed25519.Sign(priv, b)
	return v, nil
}

// VerifyVerdict checks v was signed by pub; v.KeyID must name pub.
func VerifyVerdict(pub ed25519.PublicKey, v core.ScanVerdict) error {
	if len(pub) != ed25519.PublicKeySize || len(v.Signature) != ed25519.SignatureSize || v.KeyID != KeyID(pub) {
		return ErrBadSignature
	}
	b, err := SigningBytes(v)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, b, v.Signature) {
		return ErrBadSignature
	}
	return nil
}

// LoadKey reads a hex-encoded ed25519 seed (32 bytes) or private key (64 bytes) from a file.
func LoadKey(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseKey(strings.TrimSpace(string(raw)))
}

func ParseKey(h string) (ed25519.PrivateKey, error) {
	b, err := hex.DecodeString(h)
	if err != nil {
		return nil, fmt.Errorf("%w: scan key is not hex", core.ErrInvalid)
	}
	switch len(b) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(b), nil
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(b), nil
	}
	return nil, fmt.Errorf("%w: scan key has %d bytes", core.ErrInvalid, len(b))
}
