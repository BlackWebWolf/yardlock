package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// Audit actions of personal API tokens.
const (
	AuditTokenCreate      = "token.create"
	AuditTokenRevoke      = "token.revoke"
	AuditTokenAdminRevoke = "token.admin_revoke"
)

const (
	// PersonalTokenChars is the length of the random base62 part of a personal token (~256 bits).
	PersonalTokenChars = 43
	// PersonalTokenPrefixLen is how much of a token is stored and shown in clear: "ylk_" plus 6 characters.
	PersonalTokenPrefixLen = len(TokenPrefix) + 6

	DefaultPersonalTokenTTL       = 90 * 24 * time.Hour
	DefaultPersonalTokenMaxTTL    = 365 * 24 * time.Hour
	DefaultPersonalTokenMaxActive = 20
	tokenTouchEvery               = time.Minute
)

const base62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

var (
	ErrTooManyTokens = errors.New("auth: too many active tokens")
	// ErrTokenStore marks a token store failure: the caller answers 503, not 401.
	ErrTokenStore = errors.New("auth: token store unavailable")
)

// GeneratePersonalToken returns "ylk_" followed by PersonalTokenChars uniformly random base62 characters.
func GeneratePersonalToken() (string, error) {
	out := make([]byte, 0, len(TokenPrefix)+PersonalTokenChars)
	out = append(out, TokenPrefix...)
	buf := make([]byte, 64)
	for len(out) < cap(out) {
		if _, err := rand.Read(buf); err != nil {
			return "", fmt.Errorf("auth: generate token: %w", err)
		}
		for _, b := range buf {
			// 248 = 4*62: rejecting the rest keeps every character equally likely.
			if b < 248 && len(out) < cap(out) {
				out = append(out, base62[b%62])
			}
		}
	}
	return string(out), nil
}

// PersonalToken is a user's API token. Only the SHA-256 of the secret and its first characters are stored.
type PersonalToken struct {
	ID                                 int64
	Hash                               [sha256.Size]byte
	Prefix, Provider, Subject, Display string
	Name                               string
	CreatedAt, ExpiresAt               time.Time
	LastUsedAt, RevokedAt              *time.Time
	RevokedBy                          string
}

// TokenOwner is a token with what the directory knows about its owner now: the identity's IdP groups as of the
// last sign-in or re-check, and the groups assigned to it.
type TokenOwner struct {
	Token         PersonalToken
	Known         bool
	Email         string
	EmailVerified bool
	IdPGroups     []string
	Assigned      []string
}

// TokenEvent is audited with every token create or revoke, in the same transaction.
type TokenEvent struct {
	Action, Actor, Reason string
	At                    time.Time
}

// PersonalTokenStore persists personal tokens. Create and Revoke audit in the same transaction.
type PersonalTokenStore interface {
	// Create stores t and returns it with its id; ErrTooManyTokens when the owner already has maxActive live tokens.
	Create(ctx context.Context, t PersonalToken, maxActive int, ev TokenEvent) (PersonalToken, error)
	// Owner returns the token with hash h and its owner's current directory state; ErrTokenNotFound if none.
	Owner(ctx context.Context, h [sha256.Size]byte) (TokenOwner, error)
	// Touch sets last_used_at to at unless it is already later than at-tokenTouchEvery.
	Touch(ctx context.Context, id int64, at time.Time) error
	// List returns subject's unrevoked tokens (expired included), or with subject empty every live token; newest first.
	List(ctx context.Context, subject string, now time.Time, limit int) ([]PersonalToken, error)
	// Revoke revokes token id; with subject set only when it belongs to subject. ErrTokenNotFound when there is
	// no such unrevoked token.
	Revoke(ctx context.Context, id int64, subject string, ev TokenEvent) (PersonalToken, error)
}

// TokenGroupResolver computes a token owner's groups now, the way the provider resolves a session's groups.
type TokenGroupResolver interface {
	TokenGroups(ctx context.Context, o TokenOwner) ([]string, error)
}

// PersonalTokens issues and verifies personal API tokens. A token acts as its owner with the owner's current
// groups; it never carries a snapshot.
type PersonalTokens struct {
	Store PersonalTokenStore
	// Providers returns the group resolver of a sign-in provider; tokens of a provider no longer configured fail.
	Providers func(id string) (TokenGroupResolver, bool)
	MaxTTL    time.Duration
	MaxActive int
	Now       func() time.Time
	Logger    *slog.Logger
}

func (pt *PersonalTokens) now() time.Time {
	if pt.Now != nil {
		return pt.Now().UTC()
	}
	return time.Now().UTC()
}

func (pt *PersonalTokens) log() *slog.Logger {
	if pt.Logger != nil {
		return pt.Logger
	}
	return slog.Default()
}

// DefaultTTL is 90 days, or MaxTTL when that is shorter.
func (pt *PersonalTokens) DefaultTTL() time.Duration {
	return min(DefaultPersonalTokenTTL, pt.maxTTL())
}

func (pt *PersonalTokens) maxTTL() time.Duration {
	if pt.MaxTTL > 0 {
		return pt.MaxTTL
	}
	return DefaultPersonalTokenMaxTTL
}

func (pt *PersonalTokens) maxActive() int {
	if pt.MaxActive > 0 {
		return pt.MaxActive
	}
	return DefaultPersonalTokenMaxActive
}

// Create issues a token for the signed-in user p of provider and returns it with the secret, which is never stored.
func (pt *PersonalTokens) Create(ctx context.Context, provider string, p core.Principal, name string, ttl time.Duration) (PersonalToken, string, error) {
	secret, err := GeneratePersonalToken()
	if err != nil {
		return PersonalToken{}, "", err
	}
	now := pt.now()
	t := PersonalToken{
		Hash: HashToken(secret), Prefix: secret[:PersonalTokenPrefixLen], Provider: provider, Subject: p.Subject,
		Display: p.Display, Name: name, CreatedAt: now, ExpiresAt: now.Add(ttl),
	}
	t, err = pt.Store.Create(ctx, t, pt.maxActive(), TokenEvent{Action: AuditTokenCreate, Actor: p.Subject, At: now})
	if err != nil {
		return PersonalToken{}, "", err
	}
	return t, secret, nil
}

// Verify resolves a personal token to its owner as a user principal with the owner's current groups.
func (pt *PersonalTokens) Verify(ctx context.Context, tok string) (core.Principal, int64, error) {
	if !strings.HasPrefix(tok, TokenPrefix) || len(tok) != len(TokenPrefix)+PersonalTokenChars {
		return core.Principal{}, 0, ErrInvalidToken
	}
	o, err := pt.Store.Owner(ctx, HashToken(tok))
	if errors.Is(err, ErrTokenNotFound) {
		return core.Principal{}, 0, ErrInvalidToken
	}
	if err != nil {
		return core.Principal{}, 0, fmt.Errorf("%w: %w", ErrTokenStore, err)
	}
	now := pt.now()
	t := o.Token
	if t.RevokedAt != nil || !now.Before(t.ExpiresAt) || !o.Known {
		return core.Principal{}, 0, ErrInvalidToken
	}
	var groups []string
	if pt.Providers != nil {
		r, ok := pt.Providers(t.Provider)
		if !ok {
			return core.Principal{}, 0, ErrInvalidToken
		}
		if groups, err = r.TokenGroups(ctx, o); err != nil {
			if errors.Is(err, ErrIdPRefused) {
				return core.Principal{}, 0, ErrInvalidToken
			}
			return core.Principal{}, 0, fmt.Errorf("%w: %w", ErrTokenStore, err)
		}
	}
	if t.LastUsedAt == nil || now.Sub(*t.LastUsedAt) >= tokenTouchEvery {
		if err := pt.Store.Touch(ctx, t.ID, now); err != nil {
			pt.log().WarnContext(ctx, "token touch failed", "err", err)
		}
	}
	display := t.Display
	if display == "" {
		display = t.Subject
	}
	return core.Principal{Subject: t.Subject, Display: display, Kind: core.PrincipalUser, Groups: groups}, t.ID, nil
}

// TokenGroups is the effective group set of a token owner: the IdP groups of the last sign-in or re-check, the
// static mapping and the admin assignments as they are now. The account checks run again on the stored email.
func (l *OIDCLogin) TokenGroups(ctx context.Context, o TokenOwner) ([]string, error) {
	email := NormalizeEmail(o.Email)
	verified := email != "" && o.EmailVerified
	if len(l.cfg.AllowedEmails) > 0 && (!verified || !slices.Contains(l.cfg.AllowedEmails, email)) {
		return nil, fmt.Errorf("%w: email is not in allowed_emails", ErrIdPRefused)
	}
	if (l.cfg.Kind == KindGoogle || l.cfg.AllowAnyAccount) && !verified {
		return nil, fmt.Errorf("%w: email not verified", ErrIdPRefused)
	}
	var static []string
	if l.cfg.Static != nil && verified {
		var err error
		if static, err = l.cfg.Static.Groups(ctx, email); err != nil {
			return nil, err
		}
	}
	all := union(o.IdPGroups, static, o.Assigned)
	if l.cfg.RequireGroup && len(all) == 0 {
		return nil, fmt.Errorf("%w: no group left", ErrIdPRefused)
	}
	return all, nil
}

// MemPersonalTokenStore is an in-process PersonalTokenStore for tests; owners come from Directory.
type MemPersonalTokenStore struct {
	Directory *MemoryDirectory

	mu     sync.Mutex
	rows   []PersonalToken
	Events []TokenEvent
}

var _ PersonalTokenStore = (*MemPersonalTokenStore)(nil)

func (s *MemPersonalTokenStore) Create(_ context.Context, t PersonalToken, maxActive int, ev TokenEvent) (PersonalToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, r := range s.rows {
		if r.Subject == t.Subject && r.RevokedAt == nil && ev.At.Before(r.ExpiresAt) {
			n++
		}
	}
	if n >= maxActive {
		return PersonalToken{}, ErrTooManyTokens
	}
	t.ID = int64(len(s.rows) + 1)
	s.rows = append(s.rows, t)
	s.Events = append(s.Events, ev)
	return t, nil
}

func (s *MemPersonalTokenStore) Owner(ctx context.Context, h [sha256.Size]byte) (TokenOwner, error) {
	s.mu.Lock()
	i := slices.IndexFunc(s.rows, func(r PersonalToken) bool { return r.Hash == h })
	if i < 0 {
		s.mu.Unlock()
		return TokenOwner{}, ErrTokenNotFound
	}
	o := TokenOwner{Token: s.rows[i]}
	s.mu.Unlock()
	if d := s.Directory; d != nil {
		d.mu.Lock()
		u, ok := d.seen[[2]string{o.Token.Provider, o.Token.Subject}]
		d.mu.Unlock()
		if ok {
			o.Known, o.Email, o.EmailVerified, o.IdPGroups = true, u.Email, u.EmailVerified, slices.Clone(u.IdPGroups)
			var err error
			if o.Assigned, err = d.Assigned(ctx, o.Token.Provider, o.Token.Subject, u.Email, u.EmailVerified); err != nil {
				return TokenOwner{}, err
			}
		}
	}
	return o, nil
}

func (s *MemPersonalTokenStore) Touch(_ context.Context, id int64, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, r := range s.rows {
		if r.ID == id && (r.LastUsedAt == nil || r.LastUsedAt.Before(at.Add(-tokenTouchEvery))) {
			s.rows[i].LastUsedAt = &at
		}
	}
	return nil
}

func (s *MemPersonalTokenStore) List(_ context.Context, subject string, now time.Time, limit int) ([]PersonalToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []PersonalToken
	for i := len(s.rows) - 1; i >= 0 && len(out) < limit; i-- {
		r := s.rows[i]
		if r.RevokedAt != nil || (subject != "" && r.Subject != subject) || (subject == "" && !now.Before(r.ExpiresAt)) {
			continue
		}
		out = append(out, r)
	}
	return out, nil
}

func (s *MemPersonalTokenStore) Revoke(_ context.Context, id int64, subject string, ev TokenEvent) (PersonalToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, r := range s.rows {
		if r.ID == id && r.RevokedAt == nil && (subject == "" || r.Subject == subject) {
			at := ev.At
			s.rows[i].RevokedAt, s.rows[i].RevokedBy = &at, ev.Actor
			s.Events = append(s.Events, ev)
			return s.rows[i], nil
		}
	}
	return PersonalToken{}, ErrTokenNotFound
}
