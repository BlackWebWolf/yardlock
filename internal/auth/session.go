package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// SessionCookie carries the __Host- prefix so sibling subdomains cannot set or shadow it;
// InsecureSessionCookie is used only when Secure is false (local development).
const (
	SessionCookie         = "__Host-yardlock_session"
	InsecureSessionCookie = "yardlock_session"
	maxSessionTTL         = 24 * time.Hour
	minSessionKey         = 32
	sessionIDBytes        = 32
	touchEvery            = time.Minute
	defaultMaxStaleness   = time.Hour
	sessionIDMACContext   = "yardlock/session-id\x00"
	refreshSealKeyDomain  = "yardlock/session-refresh-token"
)

const (
	DefaultSessionIdle  = time.Hour
	DefaultGroupRecheck = 5 * time.Minute
)

// ErrSessionStore marks a store failure: the caller answers 503, not 401.
var ErrSessionStore = errors.New("auth: session store unavailable")

// SessionManager issues and resolves server-side sessions. The cookie holds a random 256-bit id signed
// with Key (PrevKeys verify during rotation); the store keeps only the id's SHA-256.
type SessionManager struct {
	Store    SessionStore
	Key      []byte
	PrevKeys [][]byte
	// TTL is the absolute session lifetime; IdleTimeout ends a session without requests.
	TTL         time.Duration
	IdleTimeout time.Duration
	// RecheckEvery is how often the session's provider re-reads group membership.
	RecheckEvery time.Duration
	// MaxGroupStaleness bounds how long groups stay usable while the IdP is unreachable.
	MaxGroupStaleness time.Duration
	// Refreshers re-read groups per provider id; a session whose provider has none ends at its re-check.
	Refreshers map[string]GroupRefresher
	Logger     *slog.Logger
	Now        func() time.Time
	Secure     bool
}

func NewSessionManager(store SessionStore, key []byte, ttl time.Duration, prevKeys ...[]byte) (*SessionManager, error) {
	if store == nil {
		return nil, errors.New("auth: session store required")
	}
	for _, k := range append([][]byte{key}, prevKeys...) {
		if len(k) < minSessionKey {
			return nil, errors.New("auth: session keys must be at least 32 bytes")
		}
	}
	if ttl <= 0 || ttl > maxSessionTTL {
		return nil, errors.New("auth: session ttl must be within (0, 24h]")
	}
	return &SessionManager{
		Store: store, Key: key, PrevKeys: prevKeys, TTL: ttl, IdleTimeout: min(DefaultSessionIdle, ttl),
		RecheckEvery: DefaultGroupRecheck, MaxGroupStaleness: defaultMaxStaleness, Now: time.Now, Secure: true,
	}, nil
}

func (m *SessionManager) log() *slog.Logger {
	if m.Logger != nil {
		return m.Logger
	}
	return slog.Default()
}

func (m *SessionManager) CookieName() string {
	if m.Secure {
		return SessionCookie
	}
	return InsecureSessionCookie
}

func macSign(key, b []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(b)
	return mac.Sum(nil)
}

func hashID(id []byte) []byte {
	h := sha256.Sum256(id)
	return h[:]
}

func idMAC(key, id []byte) []byte { return macSign(key, append([]byte(sessionIDMACContext), id...)) }

func (m *SessionManager) validMAC(id, s []byte) bool {
	ok := hmac.Equal(s, idMAC(m.Key, id))
	for _, k := range m.PrevKeys {
		ok = hmac.Equal(s, idMAC(k, id)) || ok
	}
	return ok
}

// parse verifies the cookie value's signature and returns the id's hash.
func (m *SessionManager) parse(v string) ([]byte, error) {
	body, sig, ok := strings.Cut(v, ".")
	if !ok {
		return nil, ErrInvalidToken
	}
	enc := base64.RawURLEncoding
	id, err := enc.DecodeString(body)
	if err != nil || len(id) != sessionIDBytes {
		return nil, ErrInvalidToken
	}
	s, err := enc.DecodeString(sig)
	if err != nil || !m.validMAC(id, s) {
		return nil, ErrInvalidToken
	}
	return hashID(id), nil
}

// Issue creates a session of the default provider for p and returns the cookie value.
func (m *SessionManager) Issue(ctx context.Context, p core.Principal, refresh, userAgent string) (string, error) {
	return m.IssueFor(ctx, DefaultProvider, p, refresh, userAgent)
}

// IssueFor creates a session signed in through provider. refresh is the IdP refresh token, if any.
func (m *SessionManager) IssueFor(ctx context.Context, provider string, p core.Principal, refresh, userAgent string) (string, error) {
	id := make([]byte, sessionIDBytes)
	if _, err := rand.Read(id); err != nil {
		return "", fmt.Errorf("auth: rand: %w", err)
	}
	h := hashID(id)
	now := m.Now().UTC()
	rec := SessionRecord{
		IDHash: h, Provider: provider, Subject: p.Subject, Display: p.Display, Groups: p.Groups, UserAgent: truncate(userAgent, 256),
		CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(m.TTL), GroupsCheckedAt: now, GroupsVerifiedAt: now,
	}
	if refresh != "" {
		var err error
		if rec.RefreshEnc, err = m.seal(h, []byte(refresh)); err != nil {
			return "", err
		}
	}
	if err := m.Store.Create(ctx, rec); err != nil {
		return "", fmt.Errorf("%w: %w", ErrSessionStore, err)
	}
	enc := base64.RawURLEncoding
	return enc.EncodeToString(id) + "." + enc.EncodeToString(idMAC(m.Key, id)), nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func (m *SessionManager) live(rec SessionRecord, now time.Time) bool {
	return rec.RevokedAt == nil && now.Before(rec.ExpiresAt) && now.Sub(rec.LastSeenAt) < m.IdleTimeout
}

// Resolve returns the principal behind a cookie value, applying revocation, lifetime, idle timeout
// and the periodic group re-check.
func (m *SessionManager) Resolve(ctx context.Context, v string) (core.Principal, error) {
	h, err := m.parse(v)
	if err != nil {
		return core.Principal{}, err
	}
	rec, err := m.Store.Get(ctx, h)
	if errors.Is(err, ErrSessionNotFound) {
		return core.Principal{}, ErrInvalidToken
	}
	if err != nil {
		return core.Principal{}, fmt.Errorf("%w: %w", ErrSessionStore, err)
	}
	now := m.Now().UTC()
	if !m.live(rec, now) {
		return core.Principal{}, ErrInvalidToken
	}
	if len(m.Refreshers) > 0 && now.Sub(rec.GroupsCheckedAt) >= m.RecheckEvery {
		if err := m.recheck(ctx, &rec, now); err != nil {
			return core.Principal{}, err
		}
	}
	if now.Sub(rec.LastSeenAt) >= touchEvery {
		if err := m.Store.Touch(ctx, h, now); err != nil {
			m.log().WarnContext(ctx, "session touch failed", "err", err)
		}
	}
	return core.Principal{Subject: rec.Subject, Display: rec.Display, Kind: core.PrincipalUser, Groups: rec.Groups}, nil
}

// recheck refreshes rec's groups from the IdP. Only the request that wins the claim calls the IdP, so a
// rotating refresh token is never used twice concurrently; the others keep the groups they read.
func (m *SessionManager) recheck(ctx context.Context, rec *SessionRecord, now time.Time) error {
	won, err := m.Store.ClaimRecheck(ctx, rec.IDHash, rec.GroupsCheckedAt, now)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrSessionStore, err)
	}
	if !won {
		return nil
	}
	var groups []string
	var next string
	refresh, err := m.open(rec.IDHash, rec.RefreshEnc)
	if err == nil {
		groups, next, err = m.refresh(ctx, rec, string(refresh))
	}
	switch {
	case err == nil:
		enc, err := m.seal(rec.IDHash, []byte(next))
		if err != nil {
			return err
		}
		if err := m.Store.SetGroups(ctx, rec.IDHash, groups, enc, now); err != nil {
			return fmt.Errorf("%w: %w", ErrSessionStore, err)
		}
		rec.Groups = groups
		return nil
	case errors.Is(err, errIdPUnavailable):
		m.log().WarnContext(ctx, "idp group recheck failed", "subject", rec.Subject, "err", err)
		if now.Sub(rec.GroupsVerifiedAt) >= m.MaxGroupStaleness {
			return ErrInvalidToken
		}
		return nil
	}
	ev := SessionEvent{Action: AuditSessionIdPEnd, Actor: core.SystemPrincipal.Subject, Reason: err.Error(), At: now}
	if _, rerr := m.Store.Revoke(ctx, rec.IDHash, ev); rerr != nil {
		return fmt.Errorf("%w: %w", ErrSessionStore, rerr)
	}
	return ErrInvalidToken
}

func (m *SessionManager) refresh(ctx context.Context, rec *SessionRecord, token string) ([]string, string, error) {
	p := rec.Provider
	if p == "" {
		p = DefaultProvider
	}
	r, ok := m.Refreshers[p]
	if !ok {
		return nil, "", fmt.Errorf("%w: provider %q is no longer configured", ErrIdPRefused, p)
	}
	return r.Refresh(ctx, rec.Subject, token)
}

func (m *SessionManager) cookieValue(r *http.Request) (string, bool) {
	c, err := r.Cookie(m.CookieName())
	if err != nil {
		return "", false
	}
	return c.Value, true
}

// FromRequest resolves the session cookie of r.
func (m *SessionManager) FromRequest(r *http.Request) (core.Principal, error) {
	v, ok := m.cookieValue(r)
	if !ok {
		return core.Principal{}, ErrInvalidToken
	}
	return m.Resolve(r.Context(), v)
}

// currentHash returns the hash of the signed session id in r, whether or not the session is still live.
func (m *SessionManager) currentHash(r *http.Request) ([]byte, bool) {
	v, ok := m.cookieValue(r)
	if !ok {
		return nil, false
	}
	h, err := m.parse(v)
	return h, err == nil
}

// current returns the live session record of r's cookie; Resolve already ran for this request.
func (m *SessionManager) current(r *http.Request) (SessionRecord, bool) {
	h, ok := m.currentHash(r)
	if !ok {
		return SessionRecord{}, false
	}
	rec, err := m.Store.Get(r.Context(), h)
	if err != nil || !m.live(rec, m.Now().UTC()) {
		return SessionRecord{}, false
	}
	if rec.Provider == "" {
		rec.Provider = DefaultProvider
	}
	return rec, true
}

// Start issues a session signed in through provider and sets its cookie.
func (m *SessionManager) Start(w http.ResponseWriter, r *http.Request, provider string, p core.Principal, refresh string) error {
	v, err := m.IssueFor(r.Context(), provider, p, refresh, r.UserAgent())
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name: m.CookieName(), Value: v, Path: "/", MaxAge: int(m.TTL.Seconds()),
		HttpOnly: true, Secure: m.Secure, SameSite: http.SameSiteLaxMode,
	})
	return nil
}

// Logout revokes the session in r, if any, and clears the cookie.
func (m *SessionManager) Logout(w http.ResponseWriter, r *http.Request) error {
	defer m.ClearCookie(w)
	h, ok := m.currentHash(r)
	if !ok {
		return nil
	}
	rec, err := m.Store.Get(r.Context(), h)
	if errors.Is(err, ErrSessionNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%w: %w", ErrSessionStore, err)
	}
	if _, err = m.Store.Revoke(r.Context(), h, SessionEvent{Action: AuditSessionLogout, Actor: rec.Subject, At: m.Now().UTC()}); err != nil {
		return fmt.Errorf("%w: %w", ErrSessionStore, err)
	}
	return nil
}

func (m *SessionManager) ClearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: m.CookieName(), Path: "/", MaxAge: -1, HttpOnly: true, Secure: m.Secure, SameSite: http.SameSiteLaxMode,
	})
}
