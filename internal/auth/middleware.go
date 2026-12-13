package auth

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

type ctxKey int

const (
	principalKey ctxKey = iota
	pipelineKey
)

func PrincipalFrom(ctx context.Context) (core.Principal, bool) {
	p, ok := ctx.Value(principalKey).(core.Principal)
	return p, ok
}

// WithPrincipal attaches p, for handlers that authenticate requests themselves (the OCI registry's bearer tokens).
func WithPrincipal(ctx context.Context, p core.Principal) context.Context {
	return context.WithValue(ctx, principalKey, p)
}

func PipelineFrom(ctx context.Context) (PipelineInfo, bool) {
	p, ok := ctx.Value(pipelineKey).(PipelineInfo)
	return p, ok
}

// Authenticator implements core.Authenticator. Sessions, JWT and GitHub may be nil.
type Authenticator struct {
	JWT      *JWTVerifier
	GitHub   *GitHubVerifier
	Tokens   TokenStore
	Sessions *SessionManager
}

type verifyFunc func(context.Context, string) (core.Principal, PipelineInfo, error)

// pipelineVerifier routes a JWT by its unverified iss; the chosen verifier then checks the signature and issuer.
func (a *Authenticator) pipelineVerifier(raw string) verifyFunc {
	if a.GitHub != nil {
		var c jwt.Claims
		if tok, err := jwt.ParseSigned(raw, jwtAlgs); err == nil && tok.UnsafeClaimsWithoutVerification(&c) == nil && c.Issuer == a.GitHub.Issuer() {
			return a.GitHub.Verify
		}
	}
	if a.JWT != nil {
		return a.JWT.Verify
	}
	return nil
}

var _ core.Authenticator = (*Authenticator)(nil)

// ErrCrossOrigin rejects a cookie-authenticated unsafe request from another origin (CSRF).
var ErrCrossOrigin = errors.New("auth: cross-origin request")

var csrf = http.NewCrossOriginProtection()

func (a *Authenticator) Authenticate(r *http.Request) (core.Principal, error) {
	p, _, err := a.authenticate(r)
	return p, err
}

func (a *Authenticator) authenticate(r *http.Request) (core.Principal, *PipelineInfo, error) {
	if h := r.Header.Get("Authorization"); h != "" {
		scheme, tok, ok := strings.Cut(h, " ")
		if !ok || !strings.EqualFold(scheme, "Bearer") || tok == "" {
			return core.Principal{}, nil, ErrInvalidToken
		}
		if strings.HasPrefix(tok, TokenPrefix) {
			if a.Tokens == nil {
				return core.Principal{}, nil, ErrInvalidToken
			}
			p, err := VerifyToken(r.Context(), a.Tokens, tok)
			return p, nil, err
		}
		verify := a.pipelineVerifier(tok)
		if verify == nil {
			return core.Principal{}, nil, ErrInvalidToken
		}
		p, info, err := verify(r.Context(), tok)
		if err != nil {
			return core.Principal{}, nil, err
		}
		return p, &info, nil
	}
	if a.Sessions != nil {
		p, err := a.Sessions.FromRequest(r)
		if errors.Is(err, ErrSessionStore) {
			return core.Principal{}, nil, err
		}
		if err == nil {
			if err := csrf.Check(r); err != nil {
				return core.Principal{}, nil, ErrCrossOrigin
			}
			return p, nil, nil
		}
	}
	return core.Principal{}, nil, ErrInvalidToken
}

func (a *Authenticator) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, info, err := a.authenticate(r)
		if errors.Is(err, ErrCrossOrigin) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if errors.Is(err, ErrSessionStore) {
			http.Error(w, "service unavailable", http.StatusServiceUnavailable)
			return
		}
		if err != nil {
			w.Header().Set("WWW-Authenticate", `Bearer realm="yardlock"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		ctx := context.WithValue(r.Context(), principalKey, p)
		if info != nil {
			ctx = context.WithValue(ctx, pipelineKey, *info)
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// RequireRole admits principals holding at least one of roles (matched against Groups).
func RequireRole(roles ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p, ok := PrincipalFrom(r.Context())
			if !ok {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			if !slices.ContainsFunc(p.Groups, func(g string) bool { return slices.Contains(roles, g) }) {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
