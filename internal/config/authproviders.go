package config

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

const (
	ProviderKindOIDC   = "oidc"
	ProviderKindGoogle = "google"
	// DefaultProviderID is the provider built from the YARDLOCK_OIDC_* variables.
	DefaultProviderID = "default"
	GoogleIssuer      = "https://accounts.google.com"
)

var (
	providerIDRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	domainRe     = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
)

// AuthProvider is one sign-in option of the UI.
type AuthProvider struct {
	ID, Name, Kind string
	Issuer         string
	ClientID       string
	ClientSecret   string
	Scopes         []string
	// GroupsClaim is read from the ID token / userinfo (oidc only; empty = no IdP groups).
	GroupsClaim string
	// AllowedHostedDomains are the Google Workspace domains (`hd` claim) that may sign in; required for google.
	AllowedHostedDomains []string
	// RequireGroup refuses sign-in (and ends sessions at re-check) without any effective group.
	RequireGroup bool
	// StaticGroupsFile maps emails and domains to groups (optional seed source).
	StaticGroupsFile string
	// Workspace reads group membership from the Cloud Identity groups API (google only).
	Workspace *WorkspaceGroups
}

type WorkspaceGroups struct {
	CredentialsFile string
	// Groups maps a Google group email to the Yardlock group it grants; unlisted groups grant nothing.
	Groups map[string]string
}

type providersDoc struct {
	Providers []providerDoc `yaml:"providers"`
}

type providerDoc struct {
	ID                   string        `yaml:"id"`
	Name                 string        `yaml:"name"`
	Kind                 string        `yaml:"kind"`
	Issuer               string        `yaml:"issuer"`
	ClientID             string        `yaml:"client_id"`
	ClientSecretFile     string        `yaml:"client_secret_file"`
	Scopes               []string      `yaml:"scopes"`
	AllowedHostedDomains []string      `yaml:"allowed_hosted_domains"`
	RequireGroup         *bool         `yaml:"require_group"`
	Groups               groupsSources `yaml:"groups"`
}

type groupsSources struct {
	Claim           *string        `yaml:"claim"`
	StaticFile      string         `yaml:"static_file"`
	GoogleWorkspace *workspaceDoc  `yaml:"google_workspace"`
	Extra           map[string]any `yaml:",inline"`
}

type workspaceDoc struct {
	CredentialsFile string            `yaml:"credentials_file"`
	Groups          map[string]string `yaml:"groups"`
}

// loadAuthProviders builds the provider list: `default` from the YARDLOCK_OIDC_* variables, then the
// providers file in order.
func (l *loader) loadAuthProviders(c *Config) {
	if c.OIDCIssuer != "" {
		c.AuthProviders = append(c.AuthProviders, AuthProvider{
			ID: DefaultProviderID, Name: l.str("OIDC_DISPLAY_NAME", "Single sign-on"), Kind: ProviderKindOIDC,
			Issuer: c.OIDCIssuer, ClientID: c.OIDCClientID, ClientSecret: c.OIDCClientSecret,
			Scopes: c.OIDCScopes, GroupsClaim: c.OIDCGroupsClaim,
		})
	} else {
		l.raw("OIDC_DISPLAY_NAME")
	}
	path := l.str("AUTH_PROVIDERS_FILE", "")
	if path == "" {
		return
	}
	ps, err := parseAuthProviders(l.readFile, path)
	if err != nil {
		l.errorf("%sAUTH_PROVIDERS_FILE: %w", prefix, err)
		return
	}
	c.AuthProvidersFile = path
	c.AuthProviders = append(c.AuthProviders, ps...)
}

func parseAuthProviders(readFile func(string) ([]byte, error), path string) ([]AuthProvider, error) {
	b, err := readFile(path)
	if err != nil {
		return nil, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	var doc providersDoc
	if err := dec.Decode(&doc); err != nil {
		return nil, err
	}
	var out []AuthProvider
	var errs []error
	for i, d := range doc.Providers {
		p, err := d.build(readFile)
		if err != nil {
			errs = append(errs, fmt.Errorf("provider %d (%q): %w", i, d.ID, err))
			continue
		}
		out = append(out, p)
	}
	return out, errors.Join(errs...)
}

func (d providerDoc) build(readFile func(string) ([]byte, error)) (AuthProvider, error) {
	if len(d.Groups.Extra) > 0 {
		return AuthProvider{}, fmt.Errorf("groups: unknown keys %v", slices.Sorted(maps.Keys(d.Groups.Extra)))
	}
	p := AuthProvider{
		ID: d.ID, Name: d.Name, Kind: d.Kind, Issuer: d.Issuer, ClientID: d.ClientID, Scopes: d.Scopes,
		StaticGroupsFile: d.Groups.StaticFile,
	}
	for _, h := range d.AllowedHostedDomains {
		p.AllowedHostedDomains = append(p.AllowedHostedDomains, strings.ToLower(strings.TrimSpace(h)))
	}
	if d.ClientSecretFile == "" {
		return p, errors.New("client_secret_file is required")
	}
	s, err := readFile(d.ClientSecretFile)
	if err != nil {
		return p, fmt.Errorf("client_secret_file: %w", err)
	}
	p.ClientSecret = strings.TrimSpace(string(s))
	switch d.Kind {
	case ProviderKindOIDC:
		p.GroupsClaim = "groups"
		if d.Groups.Claim != nil {
			p.GroupsClaim = *d.Groups.Claim
		}
		if d.Groups.GoogleWorkspace != nil {
			return p, errors.New("groups.google_workspace needs kind google")
		}
		if len(d.AllowedHostedDomains) > 0 {
			return p, errors.New("allowed_hosted_domains needs kind google")
		}
	case ProviderKindGoogle:
		if p.Issuer == "" {
			p.Issuer = GoogleIssuer
		}
		if d.Groups.Claim != nil {
			return p, errors.New("google ID tokens carry no groups claim; use groups.static_file, groups.google_workspace or assignments")
		}
		if w := d.Groups.GoogleWorkspace; w != nil {
			p.Workspace = &WorkspaceGroups{CredentialsFile: w.CredentialsFile, Groups: w.Groups}
		}
	}
	p.RequireGroup = d.Kind == ProviderKindGoogle
	if d.RequireGroup != nil {
		p.RequireGroup = *d.RequireGroup
	}
	return p, nil
}

func validateProviders(ps []AuthProvider) []error {
	var errs []error
	add := func(p AuthProvider, format string, a ...any) {
		errs = append(errs, fmt.Errorf("auth provider %q: %s", p.ID, fmt.Sprintf(format, a...)))
	}
	seen := map[string]bool{}
	for _, p := range ps {
		if !providerIDRe.MatchString(p.ID) {
			add(p, "id must match %s", providerIDRe)
		}
		if seen[p.ID] {
			add(p, "id is used twice")
		}
		seen[p.ID] = true
		if strings.TrimSpace(p.Name) == "" || len(p.Name) > 64 {
			add(p, "name is required (at most 64 characters)")
		}
		if p.ClientID == "" || p.ClientSecret == "" {
			add(p, "client_id and a client secret are required")
		}
		switch p.Kind {
		case ProviderKindOIDC:
			if p.Issuer == "" {
				add(p, "issuer is required")
			}
		case ProviderKindGoogle:
			if len(p.AllowedHostedDomains) == 0 {
				add(p, "allowed_hosted_domains is required: without it any Google account could sign in")
			}
			for _, h := range p.AllowedHostedDomains {
				if !domainRe.MatchString(h) || h == "gmail.com" || h == "googlemail.com" {
					add(p, "allowed_hosted_domains: %q is not a Workspace domain", h)
				}
			}
			if slices.Contains(p.Scopes, "offline_access") {
				add(p, "google refuses the offline_access scope; refresh tokens come from access_type=offline")
			}
			if w := p.Workspace; w != nil && (w.CredentialsFile == "" || len(w.Groups) == 0) {
				add(p, "groups.google_workspace needs credentials_file and a non-empty groups map")
			}
		default:
			add(p, "kind must be oidc or google, got %q", p.Kind)
		}
	}
	return errs
}
