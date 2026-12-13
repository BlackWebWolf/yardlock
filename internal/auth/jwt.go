// Package auth authenticates callers: GitLab CI job JWTs, API tokens and OIDC sessions.
package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

var ErrInvalidToken = errors.New("auth: invalid token")

const (
	jwksMaxBody      = 1 << 20
	jwksMinRefresh   = 30 * time.Second
	jwksTTL          = time.Hour
	jwksFetchTimeout = 10 * time.Second
	minRSABits       = 2048
)

var jwtAlgs = []jose.SignatureAlgorithm{jose.RS256, jose.ES256}

// PipelineInfo is the CI context attached to a pipeline principal. RefProtected gates the
// protected-ref feeds (F05): GitLab's ref_protected="true", or for GitHub Actions a configured protected ref or
// environment.
type PipelineInfo struct {
	ProjectID      string
	ProjectPath    string
	PipelineID     string
	PipelineSource string
	JobID          string
	Ref            string
	RefType        string
	RefProtected   bool
	// UserLogin and UserEmail name the user whose action ran the pipeline; empty when the token lacks them.
	UserLogin string
	UserEmail string
	// WorkflowRef and Environment come from GitHub Actions tokens only.
	WorkflowRef string
	Environment string
	// OriginRequesters are recorded on the pipeline's requests, so the triggering user cannot decide them.
	OriginRequesters []string
}

type JWTConfig struct {
	Issuer   string
	Audience string
	// Namespaces lists the GitLab groups/projects whose pipelines may authenticate
	// (exact path or path prefix ending at a "/" boundary). Required: on a shared GitLab
	// any project can mint a job JWT with our audience.
	Namespaces []string
	Leeway     time.Duration
	Client     *http.Client
	Now        func() time.Time
	// Groups are granted to every verified pipeline principal.
	Groups []string
}

type JWTVerifier struct {
	cfg  JWTConfig
	jwks *jwksCache
}

func NewJWTVerifier(cfg JWTConfig) (*JWTVerifier, error) {
	if cfg.Issuer == "" || cfg.Audience == "" {
		return nil, errors.New("auth: issuer and audience are required")
	}
	if len(cfg.Namespaces) == 0 {
		return nil, errors.New("auth: at least one allowed GitLab namespace is required")
	}
	for _, ns := range cfg.Namespaces {
		if strings.Trim(ns, "/") != ns || ns == "" {
			return nil, fmt.Errorf("auth: invalid namespace %q", ns)
		}
	}
	if err := checkIssuer(cfg.Issuer); err != nil {
		return nil, err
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
	return &JWTVerifier{cfg: cfg, jwks: &jwksCache{url: strings.TrimRight(cfg.Issuer, "/") + "/oauth/discovery/keys",
		client: cfg.Client, now: cfg.Now}}, nil
}

func checkIssuer(issuer string) error {
	u, err := url.Parse(issuer)
	if err != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return fmt.Errorf("auth: invalid issuer %q", issuer)
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !isLoopback(u.Hostname())) {
		return errors.New("auth: issuer must use https")
	}
	return nil
}

func checkLeeway(d time.Duration) (time.Duration, error) {
	if d == 0 {
		d = 30 * time.Second
	}
	if d < 0 || d > 5*time.Minute {
		return 0, errors.New("auth: leeway must be within (0, 5m]")
	}
	return d, nil
}

func jwksClient(c *http.Client) *http.Client {
	client := &http.Client{Timeout: jwksFetchTimeout}
	if c != nil {
		cp := *c
		client = &cp
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return client
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

type gitlabClaims struct {
	jwt.Claims
	ProjectID      string `json:"project_id"`
	ProjectPath    string `json:"project_path"`
	PipelineID     string `json:"pipeline_id"`
	PipelineSource string `json:"pipeline_source"`
	JobID          string `json:"job_id"`
	Ref            string `json:"ref"`
	RefType        string `json:"ref_type"`
	RefProtected   string `json:"ref_protected"`
	UserLogin      string `json:"user_login"`
	UserEmail      string `json:"user_email"`
}

func (v *JWTVerifier) Verify(ctx context.Context, raw string) (core.Principal, PipelineInfo, error) {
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
	var c gitlabClaims
	if err := tok.Claims(key, &c); err != nil {
		return fail(ErrInvalidToken)
	}
	if c.Expiry == nil || c.Subject == "" || c.ProjectPath == "" || c.ProjectID == "" {
		return fail(ErrInvalidToken)
	}
	exp := jwt.Expected{Issuer: v.cfg.Issuer, AnyAudience: jwt.Audience{v.cfg.Audience}, Time: v.cfg.Now()}
	if err := c.ValidateWithLeeway(exp, v.cfg.Leeway); err != nil {
		return fail(ErrInvalidToken)
	}
	if !v.allowedProject(c.ProjectPath) {
		return fail(ErrInvalidToken)
	}
	// project_id, not project_path: paths are reusable after rename/delete.
	p := core.Principal{
		Subject: "gitlab:project/" + c.ProjectID,
		Display: c.ProjectPath,
		Kind:    core.PrincipalPipeline,
		Groups:  append([]string(nil), v.cfg.Groups...),
	}
	return p, PipelineInfo{
		ProjectID: c.ProjectID, ProjectPath: c.ProjectPath, PipelineID: c.PipelineID,
		PipelineSource: c.PipelineSource, JobID: c.JobID, Ref: c.Ref, RefType: c.RefType,
		RefProtected: c.RefProtected == "true", UserLogin: c.UserLogin, UserEmail: c.UserEmail,
		OriginRequesters: emailOrigins(c.UserEmail),
	}, nil
}

func emailOrigins(email string) []string {
	if strings.TrimSpace(email) == "" {
		return nil
	}
	return []string{core.EmailOrigin(email)}
}

func (v *JWTVerifier) allowedProject(path string) bool {
	for _, ns := range v.cfg.Namespaces {
		if path == ns || strings.HasPrefix(path, ns+"/") {
			return true
		}
	}
	return false
}

// jwksCache holds an issuer's signing keys for jwksTTL; an unknown kid refetches at most every jwksMinRefresh.
type jwksCache struct {
	url    string
	client *http.Client
	now    func() time.Time

	fetchMu sync.Mutex // serialises JWKS fetches

	mu          sync.Mutex
	keys        *jose.JSONWebKeySet
	fetchedAt   time.Time
	lastAttempt time.Time
}

func (v *jwksCache) key(ctx context.Context, kid string, alg jose.SignatureAlgorithm) (any, error) {
	v.mu.Lock()
	k := v.lookup(kid, alg)
	v.mu.Unlock()
	if k != nil {
		return k, nil
	}

	v.fetchMu.Lock()
	defer v.fetchMu.Unlock()
	v.mu.Lock()
	if k := v.lookup(kid, alg); k != nil {
		v.mu.Unlock()
		return k, nil
	}
	now := v.now()
	if !v.lastAttempt.IsZero() && now.Sub(v.lastAttempt) < jwksMinRefresh {
		v.mu.Unlock()
		return nil, ErrInvalidToken
	}
	v.lastAttempt = now
	v.mu.Unlock()

	set, err := v.fetch(ctx)
	if err != nil {
		return nil, err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.keys, v.fetchedAt = set, now
	if k := v.lookup(kid, alg); k != nil {
		return k, nil
	}
	return nil, ErrInvalidToken
}

// lookup requires v.mu.
func (v *jwksCache) lookup(kid string, alg jose.SignatureAlgorithm) any {
	if v.keys == nil || v.now().Sub(v.fetchedAt) > jwksTTL {
		return nil
	}
	for _, k := range v.keys.Keys {
		if k.KeyID != kid || !k.Valid() || !k.IsPublic() || (k.Use != "" && k.Use != "sig") {
			continue
		}
		if k.Algorithm != "" && k.Algorithm != string(alg) {
			continue
		}
		if keyMatchesAlg(k.Key, alg) {
			return k.Key
		}
	}
	return nil
}

func keyMatchesAlg(key any, alg jose.SignatureAlgorithm) bool {
	switch k := key.(type) {
	case *rsa.PublicKey:
		return alg == jose.RS256 && k.N.BitLen() >= minRSABits
	case *ecdsa.PublicKey:
		return alg == jose.ES256 && k.Curve == elliptic.P256()
	}
	return false
}

func (v *jwksCache) fetch(ctx context.Context) (*jose.JSONWebKeySet, error) {
	ctx, cancel := context.WithTimeout(ctx, jwksFetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.url, nil)
	if err != nil {
		return nil, fmt.Errorf("auth: jwks request: %w", err)
	}
	resp, err := v.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("auth: fetch jwks: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("auth: fetch jwks: status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, jwksMaxBody+1))
	if err != nil {
		return nil, fmt.Errorf("auth: read jwks: %w", err)
	}
	if len(body) > jwksMaxBody {
		return nil, errors.New("auth: jwks too large")
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, fmt.Errorf("auth: decode jwks: %w", err)
	}
	return &set, nil
}
