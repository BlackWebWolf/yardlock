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
	personalTokenKey
)

func PrincipalFrom(ctx context.Context) (core.Principal, bool) {
	p, ok := ctx.Value(principalKey).(core.Principal)
	return p, ok
}

// WithPrincipal attaches p, for handlers that authenticate requests themselves (the OCI registry's bearer tokens).
func WithPrincipal(ctx context.Context, p core.Principal) context.Context {
	return context.WithValue(ctx, principalKey, p)
}

// PersonalTokenFrom returns the id of the personal API token the request authenticated with, if any.
func PersonalTokenFrom(ctx context.Context) (int64, bool) {
	id, ok := ctx.Value(personalTokenKey).(int64)
	return id, ok
}

func PipelineFrom(ctx context.Context) (PipelineInfo, bool) {
	p, ok := ctx.Value(pipelineKey).(PipelineInfo)
	return p, ok
}

// Authenticator implements core.Authenticator. Sessions, JWT, GitHub, Tokens and Personal may be nil.
type Authenticator struct {
	JWT    *JWTVerifier
	GitHub *GitHubVerifier
	// Tokens are the static tokens; a ylk_ token not found there is looked up in Personal.
	Tokens   TokenStore
	Personal *PersonalTokens
	Sessions *SessionManager
}

// credential is what besides the principal a request authenticated with.
type credential struct {
	pipeline      *PipelineInfo
	personalToken int64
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

func (a *Authenticator) verifyAPIToken(ctx context.Context, tok string) (core.Principal, credential, error) {
	if a.Tokens != nil {
		if p, err := VerifyToken(ctx, a.Tokens, tok); err == nil {
			return p, credential{}, nil
		}
	}
	if a.Personal == nil {
		return core.Principal{}, credential{}, ErrInvalidToken
	}
	p, id, err := a.Personal.Verify(ctx, tok)
	return p, credential{personalToken: id}, err
}

func (a *Authenticator) authenticate(r *http.Request) (core.Principal, credential, error) {
	if h := r.Header.Get("Authorization"); h != "" {
		scheme, tok, ok := strings.Cut(h, " ")
		if !ok || !strings.EqualFold(scheme, "Bearer") || tok == "" {
			return core.Principal{}, credential{}, ErrInvalidToken
		}
		if strings.HasPrefix(tok, TokenPrefix) {
			return a.verifyAPIToken(r.Context(), tok)
		}
		verify := a.pipelineVerifier(tok)
		if verify == nil {
			return core.Principal{}, credential{}, ErrInvalidToken
		}
		p, info, err := verify(r.Context(), tok)
		if err != nil {
			return core.Principal{}, credential{}, err
		}
		return p, credential{pipeline: &info}, nil
	}
	if a.Sessions != nil {
		p, err := a.Sessions.FromRequest(r)
		if errors.Is(err, ErrSessionStore) {
			return core.Principal{}, credential{}, err
		}
		if err == nil {
			if err := csrf.Check(r); err != nil {
				return core.Principal{}, credential{}, ErrCrossOrigin
			}
			return p, credential{}, nil
		}
	}
	return core.Principal{}, credential{}, ErrInvalidToken
}

func (a *Authenticator) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, cred, err := a.authenticate(r)
		if errors.Is(err, ErrCrossOrigin) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if errors.Is(err, ErrSessionStore) || errors.Is(err, ErrTokenStore) {
			http.Error(w, "service unavailable", http.StatusServiceUnavailable)
			return
		}
		if err != nil {
			w.Header().Set("WWW-Authenticate", `Bearer realm="yardlock"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		ctx := context.WithValue(r.Context(), principalKey, p)
		if cred.pipeline != nil {
			ctx = context.WithValue(ctx, pipelineKey, *cred.pipeline)
		}
		if cred.personalToken != 0 {
			ctx = context.WithValue(ctx, personalTokenKey, cred.personalToken)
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
