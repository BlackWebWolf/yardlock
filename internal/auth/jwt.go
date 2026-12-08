// Package auth authenticates callers: GitLab CI job JWTs, API tokens and OIDC sessions.
package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

var ErrInvalidToken = errors.New("auth: invalid token")

const (
	jwksMaxBody    = 1 << 20
	jwksMinRefresh = 30 * time.Second
	jwksTTL        = time.Hour
)

// PipelineInfo is the CI context attached to a pipeline principal.
type PipelineInfo struct {
	ProjectPath string
	PipelineID  string
	Ref         string
}

type JWTConfig struct {
	Issuer   string
	Audience string
	Leeway   time.Duration
	Client   *http.Client
	Now      func() time.Time
	// Groups are granted to every verified pipeline principal.
	Groups []string
}

type JWTVerifier struct {
	cfg JWTConfig

	mu        sync.Mutex
	keys      *jose.JSONWebKeySet
	fetchedAt time.Time
}

func NewJWTVerifier(cfg JWTConfig) (*JWTVerifier, error) {
	if cfg.Issuer == "" || cfg.Audience == "" {
		return nil, errors.New("auth: issuer and audience are required")
	}
	if cfg.Leeway == 0 {
		cfg.Leeway = 30 * time.Second
	}
	if cfg.Client == nil {
		cfg.Client = &http.Client{Timeout: 10 * time.Second}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &JWTVerifier{cfg: cfg}, nil
}

type gitlabClaims struct {
	jwt.Claims
	ProjectPath string `json:"project_path"`
	PipelineID  string `json:"pipeline_id"`
	Ref         string `json:"ref"`
}

func (v *JWTVerifier) Verify(ctx context.Context, raw string) (core.Principal, PipelineInfo, error) {
	tok, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil || len(tok.Headers) != 1 {
		return core.Principal{}, PipelineInfo{}, ErrInvalidToken
	}
	key, err := v.key(ctx, tok.Headers[0].KeyID)
	if err != nil {
		return core.Principal{}, PipelineInfo{}, err
	}
	var c gitlabClaims
	if err := tok.Claims(key, &c); err != nil {
		return core.Principal{}, PipelineInfo{}, ErrInvalidToken
	}
	if c.Expiry == nil || c.Subject == "" || c.ProjectPath == "" {
		return core.Principal{}, PipelineInfo{}, ErrInvalidToken
	}
	exp := jwt.Expected{Issuer: v.cfg.Issuer, AnyAudience: jwt.Audience{v.cfg.Audience}, Time: v.cfg.Now()}
	if err := c.ValidateWithLeeway(exp, v.cfg.Leeway); err != nil {
		return core.Principal{}, PipelineInfo{}, ErrInvalidToken
	}
	p := core.Principal{
		Subject: "gitlab:" + c.ProjectPath,
		Display: c.ProjectPath,
		Kind:    core.PrincipalPipeline,
		Groups:  append([]string(nil), v.cfg.Groups...),
	}
	return p, PipelineInfo{ProjectPath: c.ProjectPath, PipelineID: c.PipelineID, Ref: c.Ref}, nil
}

func (v *JWTVerifier) key(ctx context.Context, kid string) (any, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if k := v.lookup(kid); k != nil {
		return k, nil
	}
	now := v.cfg.Now()
	if v.keys == nil || now.Sub(v.fetchedAt) >= jwksMinRefresh {
		if err := v.fetch(ctx); err != nil {
			return nil, err
		}
		v.fetchedAt = now
		if k := v.lookup(kid); k != nil {
			return k, nil
		}
	}
	return nil, ErrInvalidToken
}

func (v *JWTVerifier) lookup(kid string) any {
	if v.keys == nil || v.cfg.Now().Sub(v.fetchedAt) > jwksTTL {
		return nil
	}
	for _, k := range v.keys.Keys {
		if k.KeyID != kid || !k.Valid() || k.Use == "enc" {
			continue
		}
		if _, sym := k.Key.([]byte); sym {
			continue
		}
		return k.Key
	}
	return nil
}

func (v *JWTVerifier) fetch(ctx context.Context) error {
	u := strings.TrimRight(v.cfg.Issuer, "/") + "/oauth/discovery/keys"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return fmt.Errorf("auth: jwks request: %w", err)
	}
	resp, err := v.cfg.Client.Do(req)
	if err != nil {
		return fmt.Errorf("auth: fetch jwks: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("auth: fetch jwks: status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, jwksMaxBody))
	if err != nil {
		return fmt.Errorf("auth: read jwks: %w", err)
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(body, &set); err != nil {
		return fmt.Errorf("auth: decode jwks: %w", err)
	}
	v.keys = &set
	return nil
}
