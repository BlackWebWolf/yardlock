package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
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
)

type SessionManager struct {
	Key []byte
	// PrevKeys still verify sessions during key rotation; new sessions are signed with Key.
	PrevKeys [][]byte
	TTL      time.Duration
	Now      func() time.Time
	Secure   bool
}

type sessionPayload struct {
	Sub     string   `json:"sub"`
	Display string   `json:"name"`
	Groups  []string `json:"groups"`
	Exp     int64    `json:"exp"`
}

// NewSessionManager caps ttl because group membership is snapshotted into the cookie.
func NewSessionManager(key []byte, ttl time.Duration, prevKeys ...[]byte) (*SessionManager, error) {
	for _, k := range append([][]byte{key}, prevKeys...) {
		if len(k) < minSessionKey {
			return nil, errors.New("auth: session keys must be at least 32 bytes")
		}
	}
	if ttl <= 0 || ttl > maxSessionTTL {
		return nil, errors.New("auth: session ttl must be within (0, 24h]")
	}
	return &SessionManager{Key: key, PrevKeys: prevKeys, TTL: ttl, Now: time.Now, Secure: true}, nil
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

func (m *SessionManager) Encode(p core.Principal) (string, error) {
	b, err := json.Marshal(sessionPayload{Sub: p.Subject, Display: p.Display, Groups: p.Groups, Exp: m.Now().Add(m.TTL).Unix()})
	if err != nil {
		return "", fmt.Errorf("auth: encode session: %w", err)
	}
	enc := base64.RawURLEncoding
	return enc.EncodeToString(b) + "." + enc.EncodeToString(macSign(m.Key, b)), nil
}

func (m *SessionManager) Decode(v string) (core.Principal, error) {
	body, sig, ok := strings.Cut(v, ".")
	if !ok {
		return core.Principal{}, ErrInvalidToken
	}
	enc := base64.RawURLEncoding
	b, err := enc.DecodeString(body)
	if err != nil {
		return core.Principal{}, ErrInvalidToken
	}
	s, err := enc.DecodeString(sig)
	if err != nil || !m.validMAC(b, s) {
		return core.Principal{}, ErrInvalidToken
	}
	var pl sessionPayload
	now := m.Now()
	if err := json.Unmarshal(b, &pl); err != nil || now.Unix() >= pl.Exp || pl.Exp > now.Add(m.TTL).Unix() || pl.Sub == "" {
		return core.Principal{}, ErrInvalidToken
	}
	return core.Principal{Subject: pl.Sub, Display: pl.Display, Kind: core.PrincipalUser, Groups: pl.Groups}, nil
}

func (m *SessionManager) validMAC(b, s []byte) bool {
	ok := hmac.Equal(s, macSign(m.Key, b))
	for _, k := range m.PrevKeys {
		ok = hmac.Equal(s, macSign(k, b)) || ok
	}
	return ok
}

func (m *SessionManager) FromRequest(r *http.Request) (core.Principal, error) {
	c, err := r.Cookie(m.CookieName())
	if err != nil {
		return core.Principal{}, ErrInvalidToken
	}
	return m.Decode(c.Value)
}

func (m *SessionManager) SetCookie(w http.ResponseWriter, p core.Principal) error {
	v, err := m.Encode(p)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name: m.CookieName(), Value: v, Path: "/", MaxAge: int(m.TTL.Seconds()),
		HttpOnly: true, Secure: m.Secure, SameSite: http.SameSiteLaxMode,
	})
	return nil
}

func (m *SessionManager) ClearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: m.CookieName(), Path: "/", MaxAge: -1, HttpOnly: true, Secure: m.Secure, SameSite: http.SameSiteLaxMode,
	})
}
