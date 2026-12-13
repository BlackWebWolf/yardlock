package app

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/api"
	"github.com/BlackWebWolf/yardlock/internal/auth"
	"github.com/BlackWebWolf/yardlock/internal/config"
	"github.com/BlackWebWolf/yardlock/internal/core"
)

// authDeps are the DB-backed seams of buildAuth; any may be nil (no feeds, no users directory).
type authDeps struct {
	tokens        auth.TokenStore
	personal      auth.PersonalTokenStore
	sessions      auth.SessionStore
	directory     auth.Directory
	approverFeeds func(context.Context, core.Principal) ([]string, error)
	// approverGroups maps each feed approver group to its feeds (for assignable groups).
	approverGroups func(context.Context) (map[string][]string, error)
}

// buildAuth wires the authenticator, the sign-in providers and the session and users routes from cfg.
func buildAuth(ctx context.Context, cfg config.Config, log *slog.Logger, d authDeps) (*auth.Routes, error) {
	a := &auth.Authenticator{Tokens: d.tokens}
	rt := &auth.Routes{
		Auth: a, PublicOrigin: cfg.PublicURL, AdminGroups: cfg.AdminGroups, ApproverFeeds: d.approverFeeds,
		RevokerGroups: cfg.RevokerGroups, Directory: d.directory, Groups: groupCatalog(cfg, d.approverGroups),
		TrustedProxies: cfg.TrustedProxies,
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
	if cfg.GitHubOIDCAudience != "" {
		v, err := auth.NewGitHubVerifier(auth.GitHubConfig{
			Issuer: cfg.GitHubOIDCIssuer, Audience: cfg.GitHubOIDCAudience, Repositories: cfg.GitHubOIDCRepositories,
			ProtectedRefs: cfg.GitHubOIDCProtectedRefs, ProtectedEnvironments: cfg.GitHubOIDCProtectedEnvironments,
			ActorEmails: cfg.GitHubOIDCActorEmails, Groups: cfg.GitHubOIDCGroups,
		})
		if err != nil {
			return nil, err
		}
		a.GitHub = v
	}
	for _, s := range cfg.SkippedAuthProviders {
		log.Warn("auth provider skipped", "provider", s.Provider.ID, "client_secret_file", s.SecretFile, "reason", s.Reason)
	}
	if cfg.SessionKey == nil {
		return rt, nil
	}
	sm, err := auth.NewSessionManager(d.sessions, cfg.SessionKey, cfg.SessionTTL, cfg.SessionKeysPrevious...)
	if err != nil {
		return nil, err
	}
	sm.Secure = strings.HasPrefix(cfg.PublicURL, "https://")
	sm.IdleTimeout, sm.RecheckEvery, sm.Logger = cfg.SessionIdleTimeout, cfg.SessionGroupRecheck, log
	a.Sessions, rt.Sessions = sm, sm
	requests := auth.NewRateLimiter(30, time.Minute)
	for _, p := range cfg.AuthProviders {
		l, err := newLogin(ctx, cfg, p, sm, d.directory, requests, log)
		if err != nil {
			return nil, fmt.Errorf("auth provider %s: %w", p.ID, err)
		}
		rt.Logins = append(rt.Logins, l)
	}
	if d.personal != nil {
		pt := &auth.PersonalTokens{
			Store: d.personal, MaxTTL: cfg.APITokenMaxTTL, MaxActive: cfg.APITokenMaxActive, Now: sm.Now, Logger: log,
			Providers: func(id string) (auth.TokenGroupResolver, bool) {
				r, ok := sm.Refreshers[id].(auth.TokenGroupResolver)
				return r, ok
			},
		}
		a.Personal, rt.Tokens = pt, pt
	}
	return rt, nil
}

func newLogin(ctx context.Context, cfg config.Config, p config.AuthProvider, sm *auth.SessionManager, dir auth.Directory, requests *auth.RateLimiter, log *slog.Logger) (*auth.OIDCLogin, error) {
	oc := auth.OIDCConfig{
		ID: p.ID, Name: p.Name, Kind: p.Kind, Issuer: p.Issuer, ClientID: p.ClientID, ClientSecret: p.ClientSecret,
		RedirectURL: cfg.PublicURL + "/auth/callback", GroupsClaim: p.GroupsClaim, Scopes: p.Scopes,
		AllowedHostedDomains: p.AllowedHostedDomains, AllowAnyAccount: p.AllowAnyAccount, AllowedEmails: p.AllowedEmails,
		RequireGroup: p.RequireGroup, RequestLimit: requests, Sessions: sm, Logger: log,
	}
	if dir != nil {
		oc.Directory = dir
	}
	if p.StaticGroupsFile != "" {
		s, err := auth.LoadStaticGroups(p.StaticGroupsFile)
		if err != nil {
			return nil, err
		}
		oc.Static = s
	}
	if w := p.Workspace; w != nil {
		creds, err := os.ReadFile(w.CredentialsFile)
		if err != nil {
			return nil, fmt.Errorf("google workspace credentials: %w", err)
		}
		ws, err := auth.NewWorkspaceGroups(ctx, creds, w.Groups)
		if err != nil {
			return nil, err
		}
		oc.External = ws
	}
	return auth.NewOIDCLogin(ctx, oc)
}

// groupCatalog: member, feed approver (ai-tooling included), revoker, CI, audit and admin groups with what each grants.
func groupCatalog(cfg config.Config, approverGroups func(context.Context) (map[string][]string, error)) func(context.Context) ([]auth.GroupInfo, error) {
	return func(ctx context.Context) ([]auth.GroupInfo, error) {
		var out []auth.GroupInfo
		add := func(groups []string, grant string) {
			for _, g := range groups {
				out = append(out, auth.GroupInfo{Name: g, Grants: []string{grant}})
			}
		}
		add(cfg.MemberGroups, "sign in and request packages")
		if approverGroups != nil {
			m, err := approverGroups(ctx)
			if err != nil {
				return nil, err
			}
			for g, feeds := range m {
				slices.Sort(feeds)
				add([]string{g}, "approve requests into "+strings.Join(slices.Compact(feeds), ", "))
			}
		}
		add(cfg.RevokerGroups, "revoke versions in any feed")
		add(cfg.CIJWTGroups, "granted to every CI pipeline")
		add(cfg.GitHubOIDCGroups, "granted to every GitHub Actions workflow")
		audit := cfg.AuditGroups
		if len(audit) == 0 {
			audit = api.DefaultAuditGroups
		}
		add(audit, "read the audit log")
		add(cfg.AdminGroups, "manage users and groups, including admin")
		return out, nil
	}
}
