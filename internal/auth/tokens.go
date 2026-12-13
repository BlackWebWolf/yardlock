package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

const TokenPrefix = "ylk_"

var ErrTokenNotFound = errors.New("auth: token not found")

// TokenRecord never holds the plaintext token. A zero ExpiresAt never expires.
type TokenRecord struct {
	Hash      [sha256.Size]byte
	Principal core.Principal
	ExpiresAt time.Time
}

type TokenStore interface {
	Put(ctx context.Context, rec TokenRecord) error
	GetByHash(ctx context.Context, hash [sha256.Size]byte) (TokenRecord, error)
	Delete(ctx context.Context, hash [sha256.Size]byte) error
}

func HashToken(tok string) [sha256.Size]byte { return sha256.Sum256([]byte(tok)) }

func GenerateToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("auth: generate token: %w", err)
	}
	return TokenPrefix + base64.RawURLEncoding.EncodeToString(b), nil
}

// VerifyToken looks the token up by hash and re-checks the hash in constant time.
func VerifyToken(ctx context.Context, s TokenStore, tok string) (core.Principal, error) {
	if !strings.HasPrefix(tok, TokenPrefix) {
		return core.Principal{}, ErrInvalidToken
	}
	h := HashToken(tok)
	rec, err := s.GetByHash(ctx, h)
	if err != nil {
		return core.Principal{}, ErrInvalidToken
	}
	if subtle.ConstantTimeCompare(rec.Hash[:], h[:]) != 1 {
		return core.Principal{}, ErrInvalidToken
	}
	if !rec.ExpiresAt.IsZero() && !time.Now().Before(rec.ExpiresAt) {
		return core.Principal{}, ErrInvalidToken
	}
	p := rec.Principal
	p.Kind = core.PrincipalToken
	return p, nil
}

type MemTokenStore struct {
	mu sync.RWMutex
	m  map[[sha256.Size]byte]TokenRecord
}

func NewMemTokenStore() *MemTokenStore {
	return &MemTokenStore{m: map[[sha256.Size]byte]TokenRecord{}}
}

func (s *MemTokenStore) Put(_ context.Context, rec TokenRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[rec.Hash] = rec
	return nil
}

func (s *MemTokenStore) GetByHash(_ context.Context, h [sha256.Size]byte) (TokenRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.m[h]
	if !ok {
		return TokenRecord{}, ErrTokenNotFound
	}
	return rec, nil
}

func (s *MemTokenStore) Delete(_ context.Context, h [sha256.Size]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, h)
	return nil
}
