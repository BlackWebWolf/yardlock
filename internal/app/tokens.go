package app

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/auth"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

// tokenEntry is one line of YARDLOCK_API_TOKENS_FILE; only the SHA-256 of the token is stored.
type tokenEntry struct {
	SHA256  string   `json:"sha256"`
	Subject string   `json:"subject"`
	Display string   `json:"display"`
	Groups  []string `json:"groups"`
	// ExpiresAt (RFC 3339) is optional; an expired token stops authenticating without a restart.
	ExpiresAt *time.Time `json:"expires_at"`
}

// loadTokens fills an in-memory store from path; personal tokens live in the database (pgsession.Tokens).
func loadTokens(ctx context.Context, path string) (*auth.MemTokenStore, error) {
	s := auth.NewMemTokenStore()
	if path == "" {
		return s, nil
	}
	var entries []tokenEntry
	if err := readJSON(path, &entries); err != nil {
		return nil, fmt.Errorf("api tokens: %w", err)
	}
	for i, e := range entries {
		b, err := hex.DecodeString(strings.TrimPrefix(e.SHA256, "sha256:"))
		if err != nil || len(b) != 32 || e.Subject == "" {
			return nil, fmt.Errorf("api tokens: entry %d needs sha256 (64 hex) and subject", i)
		}
		rec := auth.TokenRecord{Principal: core.Principal{Subject: e.Subject, Display: e.Display, Kind: core.PrincipalToken, Groups: e.Groups}}
		copy(rec.Hash[:], b)
		if e.ExpiresAt != nil {
			rec.ExpiresAt = *e.ExpiresAt
		}
		if err := s.Put(ctx, rec); err != nil {
			return nil, err
		}
	}
	return s, nil
}
