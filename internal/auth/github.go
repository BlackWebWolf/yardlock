package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// GitHubIssuer is the issuer of GitHub Actions OIDC tokens on github.com.
const GitHubIssuer = "https://token.actions.githubusercontent.com"

type GitHubConfig struct {
	// Issuer defaults to GitHubIssuer; GitHub Enterprise Server uses https://HOST/_services/token.
	Issuer   string
	Audience string
	// Repositories lists the owners ("acme") and repositories ("acme/app") whose workflows may authenticate,
	// matched case-insensitively. A ":<id>" suffix ("acme:65", "acme/app:74") also pins repository_owner_id or
	// repository_id, so a re-registered name does not pass.
	Repositories []string
	// ProtectedRefs are full refs ("refs/heads/main") or prefixes ending in "*" ("refs/tags/v*") that count as
	// protected; GitHub issues no ref_protected claim.
	ProtectedRefs []string
	// ProtectedEnvironments are environment claims that count as protected.
	ProtectedEnvironments []string
	// ActorEmails maps GitHub logins (case-insensitive) to the email their reviewers sign in with.
	ActorEmails map[string]string
	Groups      []string
	Leeway      time.Duration
	Client      *http.Client
	Now         func() time.Time
}

type ghAllow struct {
	owner, repo, id string
}

// GitHubVerifier verifies GitHub Actions OIDC tokens.
type GitHubVerifier struct {
	cfg    GitHubConfig
	allow  []ghAllow
	emails map[string]string
	jwks   *jwksCache
}

func NewGitHubVerifier(cfg GitHubConfig) (*GitHubVerifier, error) {
	if cfg.Issuer == "" {
		cfg.Issuer = GitHubIssuer
	}
	if cfg.Audience == "" {
		return nil, errors.New("auth: github: audience is required")
	}
	if err := checkIssuer(cfg.Issuer); err != nil {
		return nil, err
	}
	if len(cfg.Repositories) == 0 {
		return nil, errors.New("auth: github: at least one allowed owner or repository is required")
	}
	v := &GitHubVerifier{emails: map[string]string{}}
	for _, e := range cfg.Repositories {
		a, err := parseGHAllow(e)
		if err != nil {
			return nil, err
		}
		v.allow = append(v.allow, a)
	}
	for _, r := range cfg.ProtectedRefs {
		if !strings.HasPrefix(r, "refs/") || strings.Contains(strings.TrimSuffix(r, "*"), "*") {
			return nil, fmt.Errorf("auth: github: protected ref %q must be a full ref (refs/...), optionally ending in *", r)
		}
	}
	for login, email := range cfg.ActorEmails {
		login, email = strings.TrimSpace(login), strings.TrimSpace(email)
		if login == "" || !strings.Contains(email, "@") {
			return nil, fmt.Errorf("auth: github: invalid actor email mapping %q=%q", login, email)
		}
		v.emails[strings.ToLower(login)] = email
	}
	leeway, err := checkLeeway(cfg.Leeway)
	if err != nil {
		return nil, err
	}
	cfg.Leeway = leeway
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	cfg.Client = jwksClient(cfg.Client)
	v.cfg = cfg
	v.jwks = &jwksCache{url: strings.TrimRight(cfg.Issuer, "/") + "/.well-known/jwks", client: cfg.Client, now: cfg.Now}
	return v, nil
}

func parseGHAllow(e string) (ghAllow, error) {
	name, id, pinned := strings.Cut(strings.TrimSpace(e), ":")
	owner, repo, hasRepo := strings.Cut(name, "/")
	bad := owner == "" || (hasRepo && (repo == "" || strings.Contains(repo, "/"))) || (pinned && !isDigits(id))
	if bad {
		return ghAllow{}, fmt.Errorf("auth: github: invalid repository entry %q (want owner, owner/repo, optional :id)", e)
	}
	return ghAllow{owner: strings.ToLower(owner), repo: strings.ToLower(repo), id: id}, nil
}

func isDigits(s string) bool {
	return s != "" && strings.Trim(s, "0123456789") == ""
}

// Issuer is the iss value this verifier accepts.
func (v *GitHubVerifier) Issuer() string { return v.cfg.Issuer }

type githubClaims struct {
	jwt.Claims
	Repository        string `json:"repository"`
	RepositoryID      string `json:"repository_id"`
	RepositoryOwner   string `json:"repository_owner"`
	RepositoryOwnerID string `json:"repository_owner_id"`
	Actor             string `json:"actor"`
	Ref               string `json:"ref"`
	RefType           string `json:"ref_type"`
	Environment       string `json:"environment"`
	EventName         string `json:"event_name"`
	WorkflowRef       string `json:"workflow_ref"`
	RunID             string `json:"run_id"`
}

func (v *GitHubVerifier) Verify(ctx context.Context, raw string) (core.Principal, PipelineInfo, error) {
	fail := func(err error) (core.Principal, PipelineInfo, error) { return core.Principal{}, PipelineInfo{}, err }
	tok, err := jwt.ParseSigned(raw, jwtAlgs)
	if err != nil || len(tok.Headers) != 1 || tok.Headers[0].KeyID == "" {
		return fail(ErrInvalidToken)
	}
	h := tok.Headers[0]
	key, err := v.jwks.key(ctx, h.KeyID, jose.SignatureAlgorithm(h.Algorithm))
	if err != nil {
		return fail(err)
	}
	var c githubClaims
	if err := tok.Claims(key, &c); err != nil {
		return fail(ErrInvalidToken)
	}
	if c.Expiry == nil || c.Subject == "" || c.RepositoryID == "" || c.RepositoryOwnerID == "" {
		return fail(ErrInvalidToken)
	}
	owner, _, ok := strings.Cut(c.Repository, "/")
	if !ok || !strings.EqualFold(owner, c.RepositoryOwner) {
		return fail(ErrInvalidToken)
	}
	exp := jwt.Expected{Issuer: v.cfg.Issuer, AnyAudience: jwt.Audience{v.cfg.Audience}, Time: v.cfg.Now()}
	if err := c.ValidateWithLeeway(exp, v.cfg.Leeway); err != nil {
		return fail(ErrInvalidToken)
	}
	if !v.allowed(c) {
		return fail(ErrInvalidToken)
	}
	info := PipelineInfo{
		ProjectID: c.RepositoryID, ProjectPath: c.Repository, PipelineID: c.RunID, PipelineSource: c.EventName,
		Ref: c.Ref, RefType: c.RefType, RefProtected: v.protected(c), UserLogin: c.Actor,
		WorkflowRef: c.WorkflowRef, Environment: c.Environment,
	}
	if c.Actor != "" {
		info.UserEmail = v.emails[strings.ToLower(c.Actor)]
		info.OriginRequesters = append(emailOrigins(info.UserEmail), "github:"+strings.ToLower(c.Actor))
	}
	// repository_id, not the name: names are reusable after rename/delete.
	p := core.Principal{
		Subject: "github:repo/" + c.RepositoryID,
		Display: c.Repository,
		Kind:    core.PrincipalPipeline,
		Groups:  append([]string(nil), v.cfg.Groups...),
	}
	return p, info, nil
}

func (v *GitHubVerifier) allowed(c githubClaims) bool {
	owner, repo, _ := strings.Cut(strings.ToLower(c.Repository), "/")
	return slices.ContainsFunc(v.allow, func(a ghAllow) bool {
		if a.repo == "" {
			return a.owner == owner && (a.id == "" || a.id == c.RepositoryOwnerID)
		}
		return a.owner == owner && a.repo == repo && (a.id == "" || a.id == c.RepositoryID)
	})
}

// protected maps the ref or environment to protection from config; nothing in the token says so by itself.
func (v *GitHubVerifier) protected(c githubClaims) bool {
	if c.Environment != "" && slices.ContainsFunc(v.cfg.ProtectedEnvironments, func(e string) bool { return strings.EqualFold(e, c.Environment) }) {
		return true
	}
	// These events run the default branch's workflow for a trigger anyone can cause (a fork's pull request).
	if c.Ref == "" || c.EventName == "pull_request_target" || c.EventName == "workflow_run" {
		return false
	}
	return slices.ContainsFunc(v.cfg.ProtectedRefs, func(p string) bool {
		if prefix, ok := strings.CutSuffix(p, "*"); ok {
			return strings.HasPrefix(c.Ref, prefix)
		}
		return c.Ref == p
	})
}
