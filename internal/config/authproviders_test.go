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
    client_id: g.apps.googleusercontent.com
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
	base := "providers:\n  - id: g\n    name: G\n    kind: google\n    client_id: c\n    client_secret_file: /s\n"
	for name, tc := range map[string]struct{ doc, want string }{
		"google without domains": {base, "allowed_hosted_domains is required"},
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
	} {
		t.Run(name, func(t *testing.T) {
			e := oidcEnv(map[string]string{"YARDLOCK_AUTH_PROVIDERS_FILE": "/p.yaml"})
			_, err := loadWithFiles(t, e, map[string]string{"/p.yaml": tc.doc, "/s": "x"})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
	e := oidcEnv(map[string]string{"YARDLOCK_AUTH_PROVIDERS_FILE": "/p.yaml"})
	if _, err := loadWithFiles(t, e, nil); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing file: %v", err)
	}
}
