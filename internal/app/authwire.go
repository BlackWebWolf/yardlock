package app

import (
	"context"
	"fmt"
	"log/slog"
	"strings"

	"github.com/BlackWebWolf/yardlock/internal/auth"
	"github.com/BlackWebWolf/yardlock/internal/config"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

// buildAuth wires the authenticator and session routes from cfg. tokens and approverFeeds are
// seams for the DB-backed token store and catalog; approverFeeds may be nil (no feeds).
func buildAuth(
	ctx context.Context, cfg config.Config, log *slog.Logger, tokens auth.TokenStore,
	sessions auth.SessionStore, approverFeeds func(context.Context, core.Principal) ([]string, error),
) (*auth.Routes, error) {
	a := &auth.Authenticator{Tokens: tokens}
	rt := &auth.Routes{
		Auth: a, PublicOrigin: cfg.PublicURL, AdminGroups: cfg.AdminGroups, ApproverFeeds: approverFeeds, RevokerGroups: cfg.RevokerGroups,
	}

	if cfg.CIJWTIssuer != "" {
		v, err := auth.NewJWTVerifier(auth.JWTConfig{
			Issuer: cfg.CIJWTIssuer, Audience: cfg.CIJWTAudience, Namespaces: cfg.CIJWTNamespaces, Groups: cfg.CIJWTGroups,
		})
		if err != nil {
			return nil, err
		}
		a.JWT = v
	}
	if cfg.SessionKey != nil {
		sm, err := auth.NewSessionManager(sessions, cfg.SessionKey, cfg.SessionTTL, cfg.SessionKeysPrevious...)
		if err != nil {
			return nil, err
		}
		sm.Secure = strings.HasPrefix(cfg.PublicURL, "https://")
		sm.IdleTimeout, sm.RecheckEvery, sm.Logger = cfg.SessionIdleTimeout, cfg.SessionGroupRecheck, log
		a.Sessions, rt.Sessions = sm, sm
		if cfg.OIDCIssuer != "" {
			l, err := auth.NewOIDCLogin(ctx, auth.OIDCConfig{
				Issuer: cfg.OIDCIssuer, ClientID: cfg.OIDCClientID, ClientSecret: cfg.OIDCClientSecret,
				RedirectURL: cfg.PublicURL + "/auth/callback", GroupsClaim: cfg.OIDCGroupsClaim, Scopes: cfg.OIDCScopes, Sessions: sm, Logger: log,
			})
			if err != nil {
				return nil, fmt.Errorf("oidc: %w", err)
			}
			rt.Login = l
		}
	}
	return rt, nil
}
