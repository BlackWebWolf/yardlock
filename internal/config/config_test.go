package config

import (
	"encoding/base64"
	"log/slog"
	"slices"
	"testing"
	"time"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func b64key(n int) string { return base64.StdEncoding.EncodeToString(make([]byte, n)) }

func oidcEnv(over map[string]string) map[string]string {
	m := map[string]string{
		"YARDLOCK_OIDC_ISSUER": "https://idp.example", "YARDLOCK_OIDC_CLIENT_ID": "c", "YARDLOCK_OIDC_CLIENT_SECRET": "sec",
		"YARDLOCK_PUBLIC_URL": "https://y.example", "YARDLOCK_SESSION_KEY": b64key(32),
	}
	for k, v := range over {
		m[k] = v
	}
	return m
}

func TestLoad(t *testing.T) {
	tests := []struct {
		name    string
		env     map[string]string
		wantErr bool
		check   func(t *testing.T, c Config)
	}{
		{name: "defaults", check: func(t *testing.T, c Config) {
			if c.ListenAddr != ":8080" || c.MetricsAddr != ":9090" || c.LogLevel != slog.LevelInfo || c.ShutdownTimeout != 30*time.Second {
				t.Fatalf("unexpected defaults: %+v", c)
			}
		}},
		{name: "overrides", env: map[string]string{
			"YARDLOCK_LISTEN_ADDR": "127.0.0.1:1", "YARDLOCK_LOG_LEVEL": "debug",
			"YARDLOCK_SHUTDOWN_TIMEOUT": "5s", "YARDLOCK_S3_BUCKET": "b",
		}, check: func(t *testing.T, c Config) {
			if c.ListenAddr != "127.0.0.1:1" || c.LogLevel != slog.LevelDebug || c.ShutdownTimeout != 5*time.Second || c.S3Bucket != "b" {
				t.Fatalf("unexpected: %+v", c)
			}
		}},
		{name: "protected ref feeds default", check: func(t *testing.T, c Config) {
			if !slices.Equal(c.ProtectedRefFeeds, []string{"staging", "prod"}) || c.RevokerGroups != nil || c.CIJWTGroups != nil {
				t.Fatalf("unexpected: %v %v %v", c.ProtectedRefFeeds, c.RevokerGroups, c.CIJWTGroups)
			}
		}},
		{name: "protected ref feeds none", env: map[string]string{"YARDLOCK_REQUIRE_PROTECTED_REF_FEEDS": "none"}, check: func(t *testing.T, c Config) {
			if c.ProtectedRefFeeds != nil {
				t.Fatalf("unexpected: %v", c.ProtectedRefFeeds)
			}
		}},
		{name: "protected ref none mixed", env: map[string]string{"YARDLOCK_REQUIRE_PROTECTED_REF_FEEDS": "none,prod"}, wantErr: true},
		{name: "recheck interval default", check: func(t *testing.T, c Config) {
			if c.RecheckInterval != 24*time.Hour || c.RecheckHour != 2 {
				t.Fatalf("recheck = %v at %d", c.RecheckInterval, c.RecheckHour)
			}
		}},
		{name: "recheck interval 6h", env: map[string]string{"YARDLOCK_RECHECK_INTERVAL": "6h", "YARDLOCK_RECHECK_HOUR": "0"}, check: func(t *testing.T, c Config) {
			if c.RecheckInterval != 6*time.Hour || c.RecheckHour != 0 {
				t.Fatalf("recheck = %v at %d", c.RecheckInterval, c.RecheckHour)
			}
		}},
		{name: "recheck interval 48h", env: map[string]string{"YARDLOCK_RECHECK_INTERVAL": "48h"}},
		{name: "recheck interval 7h", env: map[string]string{"YARDLOCK_RECHECK_INTERVAL": "7h"}, wantErr: true},
		{name: "recheck interval 30m", env: map[string]string{"YARDLOCK_RECHECK_INTERVAL": "30m"}, wantErr: true},
		{name: "revokers and pipeline groups", env: map[string]string{"YARDLOCK_REVOKER_GROUPS": "sec, oncall", "YARDLOCK_CI_JWT_GROUPS": "ci-approvers"},
			check: func(t *testing.T, c Config) {
				if !slices.Equal(c.RevokerGroups, []string{"sec", "oncall"}) || !slices.Equal(c.CIJWTGroups, []string{"ci-approvers"}) {
					t.Fatalf("unexpected: %v %v", c.RevokerGroups, c.CIJWTGroups)
				}
			}},
		{name: "member groups", env: map[string]string{"YARDLOCK_MEMBER_GROUPS": "developers, contractors"},
			check: func(t *testing.T, c Config) {
				if !slices.Equal(c.MemberGroups, []string{"developers", "contractors"}) {
					t.Fatalf("unexpected: %v", c.MemberGroups)
				}
			}},
		{name: "oci presign off by default", check: func(t *testing.T, c Config) {
			if c.OCIPresignTTL != 0 {
				t.Fatal(c.OCIPresignTTL)
			}
		}},
		{name: "oci presign s3", env: map[string]string{"YARDLOCK_OCI_PRESIGN_TTL": "5m", "YARDLOCK_BLOB_BACKEND": "s3", "YARDLOCK_S3_BUCKET": "b"},
			check: func(t *testing.T, c Config) {
				if c.OCIPresignTTL != 5*time.Minute {
					t.Fatal(c.OCIPresignTTL)
				}
			}},
		{name: "oci presign needs s3", env: map[string]string{"YARDLOCK_OCI_PRESIGN_TTL": "5m", "YARDLOCK_BLOB_BACKEND": "fs", "YARDLOCK_BLOB_FS_ROOT": "/b"}, wantErr: true},
		{name: "blob downloads stream", env: map[string]string{"YARDLOCK_BLOB_DOWNLOADS": "stream", "YARDLOCK_BLOB_BACKEND": "s3", "YARDLOCK_S3_BUCKET": "b"},
			check: func(t *testing.T, c Config) {
				if c.BlobDownloads != "stream" {
					t.Fatal(c.BlobDownloads)
				}
			}},
		{name: "blob downloads default redirect", check: func(t *testing.T, c Config) {
			if c.BlobDownloads != "redirect" {
				t.Fatal(c.BlobDownloads)
			}
		}},
		{name: "blob downloads bad", env: map[string]string{"YARDLOCK_BLOB_DOWNLOADS": "proxy"}, wantErr: true},
		{name: "stream rules out oci presign", env: map[string]string{"YARDLOCK_BLOB_DOWNLOADS": "stream", "YARDLOCK_OCI_PRESIGN_TTL": "5m", "YARDLOCK_BLOB_BACKEND": "s3", "YARDLOCK_S3_BUCKET": "b"}, wantErr: true},
		{name: "bad level", env: map[string]string{"YARDLOCK_LOG_LEVEL": "loud"}, wantErr: true},
		{name: "bad addr", env: map[string]string{"YARDLOCK_LISTEN_ADDR": "nope"}, wantErr: true},
		{name: "same addr", env: map[string]string{"YARDLOCK_LISTEN_ADDR": ":1", "YARDLOCK_METRICS_ADDR": ":1"}, wantErr: true},
		{name: "bad duration", env: map[string]string{"YARDLOCK_SHUTDOWN_TIMEOUT": "-1s"}, wantErr: true},
		{name: "oidc partial", env: map[string]string{"YARDLOCK_OIDC_ISSUER": "https://x"}, wantErr: true},
		{name: "ci partial", env: map[string]string{"YARDLOCK_CI_JWT_AUDIENCE": "a"}, wantErr: true},
		{name: "oidc full", env: oidcEnv(nil), check: func(t *testing.T, c Config) {
			if c.OIDCClientSecret != "sec" || c.PublicURL != "https://y.example" || len(c.SessionKey) != 32 || c.SessionTTL != 12*time.Hour || c.SessionIdleTimeout != time.Hour || c.SessionGroupRecheck != 5*time.Minute || c.OIDCGroupsClaim != "groups" {
				t.Fatalf("unexpected: %+v", c)
			}
		}},
		{name: "oidc needs secret", env: oidcEnv(map[string]string{"YARDLOCK_OIDC_CLIENT_SECRET": ""}), wantErr: true},
		{name: "oidc needs session key", env: oidcEnv(map[string]string{"YARDLOCK_SESSION_KEY": ""}), wantErr: true},
		{name: "oidc needs public url", env: oidcEnv(map[string]string{"YARDLOCK_PUBLIC_URL": ""}), wantErr: true},
		{name: "public url trailing slash trimmed", env: oidcEnv(map[string]string{"YARDLOCK_PUBLIC_URL": "https://y.example/"}), check: func(t *testing.T, c Config) {
			if c.PublicURL != "https://y.example" {
				t.Fatal(c.PublicURL)
			}
		}},
		{name: "public url with path", env: oidcEnv(map[string]string{"YARDLOCK_PUBLIC_URL": "https://y.example/app"}), wantErr: true},
		{name: "public url bad scheme", env: oidcEnv(map[string]string{"YARDLOCK_PUBLIC_URL": "ftp://y.example"}), wantErr: true},
		{name: "short session key", env: oidcEnv(map[string]string{"YARDLOCK_SESSION_KEY": b64key(16)}), wantErr: true},
		{name: "non-base64 session key", env: oidcEnv(map[string]string{"YARDLOCK_SESSION_KEY": "!!!"}), wantErr: true},
		{name: "rotation keys", env: oidcEnv(map[string]string{"YARDLOCK_SESSION_KEYS_PREVIOUS": b64key(32) + ", " + b64key(40)}), check: func(t *testing.T, c Config) {
			if len(c.SessionKeysPrevious) != 2 || len(c.SessionKeysPrevious[1]) != 40 {
				t.Fatalf("%+v", c.SessionKeysPrevious)
			}
		}},
		{name: "short previous key", env: oidcEnv(map[string]string{"YARDLOCK_SESSION_KEYS_PREVIOUS": b64key(8)}), wantErr: true},
		{name: "previous key without current", env: map[string]string{"YARDLOCK_SESSION_KEYS_PREVIOUS": b64key(32)}, wantErr: true},
		{name: "session ttl too long", env: oidcEnv(map[string]string{"YARDLOCK_SESSION_TTL": "25h"}), wantErr: true},
		{name: "session ttl ok", env: oidcEnv(map[string]string{"YARDLOCK_SESSION_TTL": "2h"}), check: func(t *testing.T, c Config) {
			if c.SessionTTL != 2*time.Hour {
				t.Fatal(c.SessionTTL)
			}
		}},
		{name: "session idle and recheck", env: oidcEnv(map[string]string{
			"YARDLOCK_SESSION_IDLE_TIMEOUT": "30m", "YARDLOCK_SESSION_GROUP_RECHECK": "1m", "YARDLOCK_ADMIN_GROUPS": "root, ops",
			"YARDLOCK_OIDC_SCOPES": "openid,offline_access",
		}), check: func(t *testing.T, c Config) {
			if c.SessionIdleTimeout != 30*time.Minute || c.SessionGroupRecheck != time.Minute || len(c.AdminGroups) != 2 || len(c.OIDCScopes) != 2 {
				t.Fatalf("%+v", c)
			}
		}},
		{name: "idle longer than ttl", env: oidcEnv(map[string]string{"YARDLOCK_SESSION_TTL": "30m"}), wantErr: true},
		{name: "recheck longer than idle", env: oidcEnv(map[string]string{"YARDLOCK_SESSION_GROUP_RECHECK": "2h"}), wantErr: true},
		{name: "ci needs namespaces", env: map[string]string{"YARDLOCK_CI_JWT_ISSUER": "https://gl", "YARDLOCK_CI_JWT_AUDIENCE": "a"}, wantErr: true},
		{name: "ci with namespaces", env: map[string]string{
			"YARDLOCK_CI_JWT_ISSUER": "https://gl", "YARDLOCK_CI_JWT_AUDIENCE": "a", "YARDLOCK_CI_JWT_NAMESPACES": " g1 , g2/sub,,",
		}, check: func(t *testing.T, c Config) {
			if len(c.CIJWTNamespaces) != 2 || c.CIJWTNamespaces[0] != "g1" || c.CIJWTNamespaces[1] != "g2/sub" {
				t.Fatalf("%q", c.CIJWTNamespaces)
			}
		}},
		{name: "github needs repositories", env: map[string]string{"YARDLOCK_GITHUB_OIDC_AUDIENCE": "a"}, wantErr: true},
		{name: "github repositories without audience", env: map[string]string{"YARDLOCK_GITHUB_OIDC_REPOSITORIES": "acme"}, wantErr: true},
		{name: "github issuer equals ci issuer", env: map[string]string{
			"YARDLOCK_GITHUB_OIDC_AUDIENCE": "a", "YARDLOCK_GITHUB_OIDC_REPOSITORIES": "acme", "YARDLOCK_CI_JWT_ISSUER": "https://token.actions.githubusercontent.com/",
			"YARDLOCK_CI_JWT_AUDIENCE": "a", "YARDLOCK_CI_JWT_NAMESPACES": "g",
		}, wantErr: true},
		{name: "github bad actor email", env: map[string]string{
			"YARDLOCK_GITHUB_OIDC_AUDIENCE": "a", "YARDLOCK_GITHUB_OIDC_REPOSITORIES": "acme", "YARDLOCK_GITHUB_OIDC_ACTOR_EMAILS": "octocat",
		}, wantErr: true},
		{name: "github", env: map[string]string{
			"YARDLOCK_GITHUB_OIDC_AUDIENCE": "a", "YARDLOCK_GITHUB_OIDC_REPOSITORIES": "acme, other/app:74",
			"YARDLOCK_GITHUB_OIDC_PROTECTED_REFS": "refs/heads/main,refs/tags/v*", "YARDLOCK_GITHUB_OIDC_PROTECTED_ENVIRONMENTS": "prod",
			"YARDLOCK_GITHUB_OIDC_ACTOR_EMAILS": "OctoCat = octo@example.com", "YARDLOCK_GITHUB_OIDC_GROUPS": "ci",
		}, check: func(t *testing.T, c Config) {
			if c.GitHubOIDCIssuer != "https://token.actions.githubusercontent.com" || len(c.GitHubOIDCRepositories) != 2 ||
				len(c.GitHubOIDCProtectedRefs) != 2 || c.GitHubOIDCProtectedEnvironments[0] != "prod" ||
				c.GitHubOIDCActorEmails["octocat"] != "octo@example.com" || c.GitHubOIDCGroups[0] != "ci" {
				t.Fatalf("%+v", c)
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := Load(env(tt.env))
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.check != nil {
				tt.check(t, c)
			}
		})
	}
}
