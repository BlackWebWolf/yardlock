package auth

import (
	"crypto/hmac"
	"encoding/base64"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	pendingCookie         = "__Host-yardlock_pending"
	insecurePendingCookie = "yardlock_pending"
	pendingCookieTTL      = 10 * time.Minute
	pendingMACContext     = "yardlock/pending-email\x00"
	maxLimiterKeys        = 10000
)

// RateLimiter is a token bucket per key: Burst tokens, refilled at Burst per Per.
type RateLimiter struct {
	Burst int
	Per   time.Duration
	Now   func() time.Time

	mu      sync.Mutex
	buckets map[string]*bucket
}

type bucket struct {
	tokens float64
	at     time.Time
}

func NewRateLimiter(burst int, per time.Duration) *RateLimiter {
	return &RateLimiter{Burst: burst, Per: per, Now: time.Now, buckets: map[string]*bucket{}}
}

func (l *RateLimiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.Now()
	rate := float64(l.Burst) / l.Per.Seconds()
	b, ok := l.buckets[key]
	if !ok {
		if len(l.buckets) >= maxLimiterKeys {
			l.prune(now, rate)
		}
		b = &bucket{tokens: float64(l.Burst), at: now}
		l.buckets[key] = b
	}
	b.tokens = min(float64(l.Burst), b.tokens+now.Sub(b.at).Seconds()*rate)
	b.at = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// prune drops full buckets; when none is full the map is reset (a flood of keys only resets the limiter).
func (l *RateLimiter) prune(now time.Time, rate float64) {
	for k, b := range l.buckets {
		if b.tokens+now.Sub(b.at).Seconds()*rate >= float64(l.Burst) {
			delete(l.buckets, k)
		}
	}
	if len(l.buckets) >= maxLimiterKeys {
		l.buckets = map[string]*bucket{}
	}
}

// ClientIP is the TCP peer, or behind trusted proxies the right-most X-Forwarded-For hop that is not one.
func ClientIP(r *http.Request, trusted []netip.Prefix) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	isTrusted := func(s string) bool {
		a, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil {
			return false
		}
		for _, p := range trusted {
			if p.Contains(a.Unmap()) {
				return true
			}
		}
		return false
	}
	if !isTrusted(host) {
		return host
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		h := strings.TrimSpace(hops[i])
		if h == "" {
			continue
		}
		if !isTrusted(h) {
			if _, err := netip.ParseAddr(h); err != nil {
				return host
			}
			return h
		}
	}
	return host
}

// CallbackLimit answers callbacks over the per-IP limit with login_error=rate_limited, before the code is redeemed.
func CallbackLimit(l *RateLimiter, trusted []netip.Prefix, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !l.Allow(ClientIP(r, trusted)) {
			http.Redirect(w, r, "/?login_error="+LoginRateLimited, http.StatusFound)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (m *SessionManager) pendingCookieName() string {
	if m.Secure {
		return pendingCookie
	}
	return insecurePendingCookie
}

func (m *SessionManager) pendingMAC(key []byte, email, exp string) []byte {
	return macSign(key, []byte(pendingMACContext+email+"\x00"+exp))
}

// SetPending remembers, for this browser only, which verified email just signed in without access.
func (m *SessionManager) SetPending(w http.ResponseWriter, email string) {
	exp := strconv.FormatInt(m.Now().Add(pendingCookieTTL).Unix(), 10)
	enc := base64.RawURLEncoding
	http.SetCookie(w, &http.Cookie{
		Name: m.pendingCookieName(), Value: enc.EncodeToString([]byte(email)) + "." + exp + "." + enc.EncodeToString(m.pendingMAC(m.Key, email, exp)),
		Path: "/", MaxAge: int(pendingCookieTTL.Seconds()), HttpOnly: true, Secure: m.Secure, SameSite: http.SameSiteLaxMode,
	})
}

// Pending returns the email SetPending stored, while the cookie is valid.
func (m *SessionManager) Pending(r *http.Request) (string, bool) {
	c, err := r.Cookie(m.pendingCookieName())
	if err != nil {
		return "", false
	}
	parts := strings.Split(c.Value, ".")
	if len(parts) != 3 {
		return "", false
	}
	enc := base64.RawURLEncoding
	email, e1 := enc.DecodeString(parts[0])
	mac, e2 := enc.DecodeString(parts[2])
	exp, e3 := strconv.ParseInt(parts[1], 10, 64)
	if e1 != nil || e2 != nil || e3 != nil || m.Now().Unix() > exp {
		return "", false
	}
	for _, k := range append([][]byte{m.Key}, m.PrevKeys...) {
		if hmac.Equal(mac, m.pendingMAC(k, string(email), parts[1])) {
			return string(email), true
		}
	}
	return "", false
}

func (rt *Routes) pending(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	email, ok := "", false
	if rt.Sessions != nil {
		email, ok = rt.Sessions.Pending(r)
	}
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "no pending sign-in")
		return
	}
	writeJSON(w, map[string]string{"email": email})
}
