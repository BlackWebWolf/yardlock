package scan

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

var ErrBadSignature = errors.New("scan verdict signature invalid")

// SignedVerdict is the verdict plus the identity it is bound to and the worker's signature.
type SignedVerdict struct {
	VersionID core.ID
	Digest    core.Digest
	Verdict   core.ScanVerdict
	Signature []byte
}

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
	VersionID  int64          `json:"version_id"`
	Digest     string         `json:"digest"`
	Scanner    string         `json:"scanner"`
	Status     string         `json:"status"`
	Findings   []canonFinding `json:"findings"`
	Summary    string         `json:"summary"`
	StartedAt  string         `json:"started_at"`
	FinishedAt string         `json:"finished_at"`
}

// Fixed-order struct encoding; replace with T12's RFC 8785 JCS once it lands.
func canonicalBytes(v SignedVerdict) ([]byte, error) {
	c := canonVerdict{
		VersionID:  int64(v.VersionID),
		Digest:     string(v.Digest),
		Scanner:    v.Verdict.Scanner,
		Status:     string(v.Verdict.Status),
		Findings:   make([]canonFinding, 0, len(v.Verdict.Findings)),
		Summary:    v.Verdict.Summary,
		StartedAt:  v.Verdict.StartedAt.UTC().Format(time.RFC3339Nano),
		FinishedAt: v.Verdict.FinishedAt.UTC().Format(time.RFC3339Nano),
	}
	for _, f := range v.Verdict.Findings {
		c.Findings = append(c.Findings, canonFinding{f.ID, f.Severity.String(), f.Title, f.Description, f.Location, f.FixedIn, f.URL})
	}
	return json.Marshal(c)
}

func SignVerdict(priv ed25519.PrivateKey, v SignedVerdict) (SignedVerdict, error) {
	b, err := canonicalBytes(v)
	if err != nil {
		return v, err
	}
	v.Signature = ed25519.Sign(priv, b)
	return v, nil
}

func VerifyVerdict(pub ed25519.PublicKey, v SignedVerdict) error {
	b, err := canonicalBytes(v)
	if err != nil {
		return err
	}
	if len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, b, v.Signature) {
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
