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

const SessionCookie = "yardlock_session"

type SessionManager struct {
	Key    []byte
	TTL    time.Duration
	Now    func() time.Time
	Secure bool
}

type sessionPayload struct {
	Sub     string   `json:"sub"`
	Display string   `json:"name"`
	Groups  []string `json:"groups"`
	Exp     int64    `json:"exp"`
}

func NewSessionManager(key []byte, ttl time.Duration) (*SessionManager, error) {
	if len(key) < 32 {
		return nil, errors.New("auth: session key must be at least 32 bytes")
	}
	return &SessionManager{Key: key, TTL: ttl, Now: time.Now, Secure: true}, nil
}

func (m *SessionManager) sign(b []byte) []byte {
	mac := hmac.New(sha256.New, m.Key)
	mac.Write(b)
	return mac.Sum(nil)
}

func (m *SessionManager) Encode(p core.Principal) (string, error) {
	b, err := json.Marshal(sessionPayload{Sub: p.Subject, Display: p.Display, Groups: p.Groups, Exp: m.Now().Add(m.TTL).Unix()})
	if err != nil {
		return "", fmt.Errorf("auth: encode session: %w", err)
	}
	enc := base64.RawURLEncoding
	return enc.EncodeToString(b) + "." + enc.EncodeToString(m.sign(b)), nil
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
	if err != nil || !hmac.Equal(s, m.sign(b)) {
		return core.Principal{}, ErrInvalidToken
	}
	var pl sessionPayload
	if err := json.Unmarshal(b, &pl); err != nil || m.Now().Unix() >= pl.Exp || pl.Sub == "" {
		return core.Principal{}, ErrInvalidToken
	}
	return core.Principal{Subject: pl.Sub, Display: pl.Display, Kind: core.PrincipalUser, Groups: pl.Groups}, nil
}

func (m *SessionManager) FromRequest(r *http.Request) (core.Principal, error) {
	c, err := r.Cookie(SessionCookie)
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
		Name: SessionCookie, Value: v, Path: "/", MaxAge: int(m.TTL.Seconds()),
		HttpOnly: true, Secure: m.Secure, SameSite: http.SameSiteLaxMode,
	})
	return nil
}
