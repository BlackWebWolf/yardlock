package config

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/mail"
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
	providerIDRe   = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	googleClientRe = regexp.MustCompile(`^[0-9]+-[a-z0-9]+\.apps\.googleusercontent\.com$`)
	domainRe       = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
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
	// AllowedHostedDomains are the Google Workspace domains (`hd` claim) that may sign in. A google provider
	// needs these or AllowAnyAccount (any Google account with a verified email), never both.
	AllowedHostedDomains []string
	AllowAnyAccount      bool
	// AllowedEmails, when set, admits only these verified emails (any kind).
	AllowedEmails []string
	// RequireGroup refuses sign-in (and ends sessions at re-check) without any effective group.
	RequireGroup bool
	// StaticGroupsFile maps emails and domains to groups (optional seed source).
	StaticGroupsFile string
	// Workspace reads group membership from the Cloud Identity groups API (google only).
	Workspace *WorkspaceGroups
}

// SkippedAuthProvider is a provider left out because its client secret file is missing or empty.
type SkippedAuthProvider struct {
	Provider   AuthProvider
	SecretFile string
	Reason     string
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
	AllowAnyAccount      bool          `yaml:"allow_any_account"`
	AllowedEmails        []string      `yaml:"allowed_emails"`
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
	ps, skipped, err := parseAuthProviders(l.readFile, path)
	if err != nil {
		l.errorf("%sAUTH_PROVIDERS_FILE: %w", prefix, err)
		return
	}
	c.AuthProvidersFile = path
	c.AuthProviders = append(c.AuthProviders, ps...)
	c.SkippedAuthProviders = skipped
	if len(c.AuthProviders) == 0 && len(skipped) > 0 {
		l.errorf("%sAUTH_PROVIDERS_FILE: no sign-in method left: every provider was skipped for a missing or empty client_secret_file and %sOIDC_ISSUER is unset", prefix, prefix)
	}
}

func parseAuthProviders(readFile func(string) ([]byte, error), path string) ([]AuthProvider, []SkippedAuthProvider, error) {
	b, err := readFile(path)
	if err != nil {
		return nil, nil, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	var doc providersDoc
	if err := dec.Decode(&doc); err != nil {
		return nil, nil, err
	}
	var out []AuthProvider
	var skipped []SkippedAuthProvider
	var errs []error
	for i, d := range doc.Providers {
		p, skip, err := d.build(readFile)
		switch {
		case err != nil:
			errs = append(errs, fmt.Errorf("provider %d (%q): %w", i, d.ID, err))
		case skip != "":
			skipped = append(skipped, SkippedAuthProvider{Provider: p, SecretFile: d.ClientSecretFile, Reason: skip})
		default:
			out = append(out, p)
		}
	}
	return out, skipped, errors.Join(errs...)
}

// build returns a non-empty skip reason when the client secret file is missing or empty.
func (d providerDoc) build(readFile func(string) ([]byte, error)) (AuthProvider, string, error) {
	p, err := d.buildProvider()
	if err != nil {
		return p, "", err
	}
	if d.ClientSecretFile == "" {
		return p, "", errors.New("client_secret_file is required")
	}
	s, err := readFile(d.ClientSecretFile)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return p, "client_secret_file does not exist", nil
	case err != nil:
		return p, "", fmt.Errorf("client_secret_file: %w", err)
	}
	p.ClientSecret = strings.TrimSpace(string(s))
	if p.ClientSecret == "" {
		return p, "client_secret_file is empty", nil
	}
	return p, "", nil
}

func (d providerDoc) buildProvider() (AuthProvider, error) {
	if len(d.Groups.Extra) > 0 {
		return AuthProvider{}, fmt.Errorf("groups: unknown keys %v", slices.Sorted(maps.Keys(d.Groups.Extra)))
	}
	p := AuthProvider{
		ID: d.ID, Name: d.Name, Kind: d.Kind, Issuer: d.Issuer, ClientID: d.ClientID, Scopes: d.Scopes,
		StaticGroupsFile: d.Groups.StaticFile, AllowAnyAccount: d.AllowAnyAccount,
	}
	for _, e := range d.AllowedEmails {
		p.AllowedEmails = append(p.AllowedEmails, strings.ToLower(strings.TrimSpace(e)))
	}
	for _, h := range d.AllowedHostedDomains {
		p.AllowedHostedDomains = append(p.AllowedHostedDomains, strings.ToLower(strings.TrimSpace(h)))
	}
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
	p.RequireGroup = d.Kind == ProviderKindGoogle || d.AllowAnyAccount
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
			if strings.ContainsAny(p.ClientID, "<>") {
				add(p, "client_id %q is a placeholder: paste the client id from the Google Cloud console", p.ClientID)
			} else if !googleClientRe.MatchString(p.ClientID) {
				add(p, "client_id %q is not a Google OAuth client id (<number>-<id>.apps.googleusercontent.com)", p.ClientID)
			}
			if strings.ContainsAny(p.ClientSecret, "<>") {
				add(p, "the client secret in client_secret_file is a placeholder (contains < or >)")
			}
			switch {
			case len(p.AllowedHostedDomains) == 0 && !p.AllowAnyAccount:
				add(p, "set allowed_hosted_domains (Workspace accounts) or allow_any_account: true (any Google account, groups decide access)")
			case len(p.AllowedHostedDomains) > 0 && p.AllowAnyAccount:
				add(p, "allowed_hosted_domains and allow_any_account are exclusive")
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
		if p.AllowAnyAccount && !p.RequireGroup {
			add(p, "allow_any_account needs require_group: anyone could sign in without a group")
		}
		for _, e := range p.AllowedEmails {
			if a, err := mail.ParseAddress(e); err != nil || a.Address != e {
				add(p, "allowed_emails: %q is not an email address", e)
			}
		}
	}
	return errs
}
