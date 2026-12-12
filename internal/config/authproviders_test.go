package config

import (
	"errors"
	"io/fs"
	"slices"
	"strings"
	"testing"
)

func loadWithFiles(t *testing.T, e map[string]string, files map[string]string) (Config, error) {
	t.Helper()
	l := &loader{getenv: env(e), readFile: func(p string) ([]byte, error) {
		if s, ok := files[p]; ok {
			return []byte(s), nil
		}
		return nil, fs.ErrNotExist
	}}
	return load(l)
}

const googleProvider = `providers:
  - id: google
    name: Google
    kind: google
    client_id: 1234567890-abc.apps.googleusercontent.com
    client_secret_file: /s/google
    allowed_hosted_domains: [Example.com]
    groups:
      static_file: /etc/yardlock/groups.yaml
`

func TestAuthProvidersFile(t *testing.T) {
	e := oidcEnv(map[string]string{"YARDLOCK_AUTH_PROVIDERS_FILE": "/p.yaml", "YARDLOCK_OIDC_DISPLAY_NAME": "Acme SSO"})
	c, err := loadWithFiles(t, e, map[string]string{"/p.yaml": googleProvider, "/s/google": "gsecret\n"})
	if err != nil {
		t.Fatal(err)
	}
	if len(c.AuthProviders) != 2 {
		t.Fatalf("providers %+v", c.AuthProviders)
	}
	d, g := c.AuthProviders[0], c.AuthProviders[1]
	if d.ID != DefaultProviderID || d.Name != "Acme SSO" || d.Kind != ProviderKindOIDC || d.Issuer != "https://idp.example" || d.GroupsClaim != "groups" || d.RequireGroup {
		t.Fatalf("default %+v", d)
	}
	if g.Issuer != GoogleIssuer || g.ClientSecret != "gsecret" || !slices.Equal(g.AllowedHostedDomains, []string{"example.com"}) ||
		!g.RequireGroup || g.GroupsClaim != "" || g.StaticGroupsFile != "/etc/yardlock/groups.yaml" {
		t.Fatalf("google %+v", g)
	}
}

func TestAuthProvidersOnlyFile(t *testing.T) {
	e := map[string]string{"YARDLOCK_AUTH_PROVIDERS_FILE": "/p.yaml", "YARDLOCK_PUBLIC_URL": "https://y.example", "YARDLOCK_SESSION_KEY": b64key(32)}
	c, err := loadWithFiles(t, e, map[string]string{"/p.yaml": googleProvider, "/s/google": "x"})
	if err != nil || len(c.AuthProviders) != 1 {
		t.Fatalf("%v %+v", err, c.AuthProviders)
	}
	delete(e, "YARDLOCK_SESSION_KEY")
	if _, err := loadWithFiles(t, e, map[string]string{"/p.yaml": googleProvider, "/s/google": "x"}); err == nil || !strings.Contains(err.Error(), "SESSION_KEY") {
		t.Fatalf("missing session key: %v", err)
	}
}

func TestAuthProvidersRefused(t *testing.T) {
	base := "providers:\n  - id: g\n    name: G\n    kind: google\n    client_id: 1-a.apps.googleusercontent.com\n    client_secret_file: /s\n"
	for name, tc := range map[string]struct{ doc, want string }{
		"google without domains": {base, "set allowed_hosted_domains (Workspace accounts) or allow_any_account: true"},
		"gmail domain":           {base + "    allowed_hosted_domains: [gmail.com]\n", "not a Workspace domain"},
		"offline_access":         {base + "    allowed_hosted_domains: [a.example]\n    scopes: [openid, offline_access]\n", "offline_access"},
		"groups claim on google": {base + "    allowed_hosted_domains: [a.example]\n    groups: {claim: groups}\n", "no groups claim"},
		"workspace without map":  {base + "    allowed_hosted_domains: [a.example]\n    groups: {google_workspace: {credentials_file: /c}}\n", "google_workspace needs"},
		"unknown key":            {base + "    allowed_hosted_domains: [a.example]\n    hd: x\n", "field hd not found"},
		"unknown groups key":     {base + "    allowed_hosted_domains: [a.example]\n    groups: {mapping: x}\n", "unknown keys"},
		"bad id":                 {strings.Replace(base, "id: g", "id: G.1", 1) + "    allowed_hosted_domains: [a.example]\n", "id must match"},
		"unknown kind":           {strings.Replace(base, "kind: google", "kind: saml", 1), "kind must be"},
		"oidc without issuer":    {strings.Replace(base, "kind: google", "kind: oidc", 1), "issuer is required"},
		"duplicate default":      {strings.Replace(base, "id: g", "id: default", 1) + "    allowed_hosted_domains: [a.example]\n", "used twice"},
		"both account modes":     {base + "    allowed_hosted_domains: [a.example]\n    allow_any_account: true\n", "exclusive"},
		"any account, no group":  {base + "    allow_any_account: true\n    require_group: false\n", "allow_any_account needs require_group"},
		"bad allowed email":      {base + "    allow_any_account: true\n    allowed_emails: [not-an-email]\n", "allowed_emails"},
		"placeholder client id":  {strings.Replace(base, "1-a.apps.googleusercontent.com", "<client id>", 1) + "    allow_any_account: true\n", `client_id "<client id>" is a placeholder`},
		"not a google client id": {strings.Replace(base, "1-a.apps.googleusercontent.com", "my-client", 1) + "    allow_any_account: true\n", "is not a Google OAuth client id"},
		"placeholder secret":     {strings.Replace(base, "/s\n", "/ph\n", 1) + "    allow_any_account: true\n", "client secret in client_secret_file is a placeholder"},
	} {
		t.Run(name, func(t *testing.T) {
			e := oidcEnv(map[string]string{"YARDLOCK_AUTH_PROVIDERS_FILE": "/p.yaml"})
			_, err := loadWithFiles(t, e, map[string]string{"/p.yaml": tc.doc, "/s": "x", "/ph": "<client secret>", "/empty": " \n"})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
			if strings.Contains(err.Error(), "client secret>") {
				t.Fatalf("secret printed: %v", err)
			}
		})
	}
	e := oidcEnv(map[string]string{"YARDLOCK_AUTH_PROVIDERS_FILE": "/p.yaml"})
	if _, err := loadWithFiles(t, e, nil); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing file: %v", err)
	}
}

func TestAuthProvidersAnyAccount(t *testing.T) {
	doc := "providers:\n  - id: google\n    name: Google\n    kind: google\n    client_id: 1234567890-abc.apps.googleusercontent.com\n" +
		"    client_secret_file: /s\n    allow_any_account: true\n    allowed_emails: [Owner@Gmail.com]\n"
	e := oidcEnv(map[string]string{"YARDLOCK_AUTH_PROVIDERS_FILE": "/p.yaml", "YARDLOCK_TRUSTED_PROXIES": "10.0.0.0/8,192.0.2.1"})
	c, err := loadWithFiles(t, e, map[string]string{"/p.yaml": doc, "/s": "x"})
	if err != nil {
		t.Fatal(err)
	}
	g := c.AuthProviders[1]
	if !g.AllowAnyAccount || !g.RequireGroup || len(g.AllowedHostedDomains) != 0 || !slices.Equal(g.AllowedEmails, []string{"owner@gmail.com"}) {
		t.Fatalf("google %+v", g)
	}
	if len(c.TrustedProxies) != 2 || c.TrustedProxies[1].String() != "192.0.2.1/32" {
		t.Fatalf("trusted proxies %v", c.TrustedProxies)
	}
	e["YARDLOCK_TRUSTED_PROXIES"] = "nope"
	if _, err := loadWithFiles(t, e, map[string]string{"/p.yaml": doc, "/s": "x"}); err == nil || !strings.Contains(err.Error(), "TRUSTED_PROXIES") {
		t.Fatalf("bad proxy: %v", err)
	}
}

func TestAuthProvidersSkipMissingSecret(t *testing.T) {
	second := "  - id: corp\n    name: Corp\n    kind: oidc\n    issuer: https://corp.example\n    client_id: c\n    client_secret_file: /s/corp\n"
	e := oidcEnv(map[string]string{"YARDLOCK_AUTH_PROVIDERS_FILE": "/p.yaml"})
	for name, files := range map[string]map[string]string{
		"missing": {"/s/corp": "x"},
		"empty":   {"/s/corp": "x", "/s/google": " \n"},
	} {
		t.Run(name, func(t *testing.T) {
			files["/p.yaml"] = googleProvider + second
			c, err := loadWithFiles(t, e, files)
			if err != nil {
				t.Fatal(err)
			}
			var ids []string
			for _, p := range c.AuthProviders {
				ids = append(ids, p.ID)
			}
			if !slices.Equal(ids, []string{DefaultProviderID, "corp"}) {
				t.Fatalf("providers %v", ids)
			}
			if len(c.SkippedAuthProviders) != 1 || c.SkippedAuthProviders[0].Provider.ID != "google" || c.SkippedAuthProviders[0].SecretFile != "/s/google" {
				t.Fatalf("skipped %+v", c.SkippedAuthProviders)
			}
		})
	}
}

func TestAuthProvidersSkippedStillValidated(t *testing.T) {
	e := oidcEnv(map[string]string{"YARDLOCK_AUTH_PROVIDERS_FILE": "/p.yaml"})
	for name, tc := range map[string]struct{ doc, want string }{
		"bad client id": {strings.Replace(googleProvider, "1234567890-abc.apps.googleusercontent.com", "my-client", 1), "is not a Google OAuth client id"},
		"unknown kind":  {strings.Replace(googleProvider, "kind: google", "kind: saml", 1), "kind must be"},
		"bad yaml":      {googleProvider + "    hd: x\n", "field hd not found"},
		"build error":   {strings.Replace(googleProvider, "kind: google", "kind: oidc", 1), "allowed_hosted_domains needs kind google"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := loadWithFiles(t, e, map[string]string{"/p.yaml": tc.doc}); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

func TestAuthProvidersNothingLeft(t *testing.T) {
	e := map[string]string{"YARDLOCK_AUTH_PROVIDERS_FILE": "/p.yaml", "YARDLOCK_PUBLIC_URL": "https://y.example", "YARDLOCK_SESSION_KEY": b64key(32)}
	if _, err := loadWithFiles(t, e, map[string]string{"/p.yaml": googleProvider}); err == nil || !strings.Contains(err.Error(), "no sign-in method left") {
		t.Fatalf("got %v", err)
	}
}
