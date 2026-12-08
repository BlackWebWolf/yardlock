// Package config loads server configuration from YARDLOCK_* environment variables.
package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"strings"
	"time"
)

type Config struct {
	ListenAddr       string
	MetricsAddr      string
	DatabaseDSN      string
	S3Bucket         string
	S3Endpoint       string
	S3Region         string
	LogLevel         slog.Level
	OIDCIssuer       string
	OIDCClientID     string
	OIDCClientSecret string
	OIDCGroupsClaim  string
	CIJWTIssuer      string
	CIJWTAudience    string
	CIJWTNamespaces  []string
	// PublicURL is the externally visible origin (scheme://host[:port]); it anchors the OIDC redirect URI and the CSRF origin check.
	PublicURL string
	// SessionKey signs sessions; SessionKeysPrevious still verify them during rotation.
	SessionKey          []byte
	SessionKeysPrevious [][]byte
	SessionTTL          time.Duration
	ShutdownTimeout     time.Duration
	RequestTimeout      time.Duration
}

const prefix = "YARDLOCK_"

// Load reads configuration using getenv (typically os.Getenv).
func Load(getenv func(string) string) (Config, error) {
	get := func(key, def string) string {
		if v := strings.TrimSpace(getenv(prefix + key)); v != "" {
			return v
		}
		return def
	}
	var errs []error
	dur := func(key string, def time.Duration) time.Duration {
		s := get(key, "")
		if s == "" {
			return def
		}
		d, err := time.ParseDuration(s)
		if err != nil || d <= 0 {
			errs = append(errs, fmt.Errorf("%s%s: invalid duration %q", prefix, key, s))
			return def
		}
		return d
	}

	c := Config{
		ListenAddr:       get("LISTEN_ADDR", ":8080"),
		MetricsAddr:      get("METRICS_ADDR", ":9090"),
		DatabaseDSN:      get("DATABASE_DSN", ""),
		S3Bucket:         get("S3_BUCKET", ""),
		S3Endpoint:       get("S3_ENDPOINT", ""),
		S3Region:         get("S3_REGION", "us-east-1"),
		OIDCIssuer:       get("OIDC_ISSUER", ""),
		OIDCClientID:     get("OIDC_CLIENT_ID", ""),
		OIDCClientSecret: get("OIDC_CLIENT_SECRET", ""),
		OIDCGroupsClaim:  get("OIDC_GROUPS_CLAIM", "groups"),
		CIJWTIssuer:      get("CI_JWT_ISSUER", ""),
		CIJWTAudience:    get("CI_JWT_AUDIENCE", ""),
		CIJWTNamespaces:  list(get("CI_JWT_NAMESPACES", "")),
		PublicURL:        strings.TrimRight(get("PUBLIC_URL", ""), "/"),
		SessionTTL:       dur("SESSION_TTL", 8*time.Hour),
		ShutdownTimeout:  dur("SHUTDOWN_TIMEOUT", 30*time.Second),
		RequestTimeout:   dur("REQUEST_TIMEOUT", 60*time.Second),
	}
	c.SessionKey = key("SESSION_KEY", get("SESSION_KEY", ""), &errs)
	for _, v := range list(get("SESSION_KEYS_PREVIOUS", "")) {
		if k := key("SESSION_KEYS_PREVIOUS", v, &errs); k != nil {
			c.SessionKeysPrevious = append(c.SessionKeysPrevious, k)
		}
	}
	if err := c.LogLevel.UnmarshalText([]byte(get("LOG_LEVEL", "info"))); err != nil {
		errs = append(errs, fmt.Errorf("%sLOG_LEVEL: %w", prefix, err))
	}
	errs = append(errs, c.validate()...)
	return c, errors.Join(errs...)
}

func list(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// key decodes a base64 session key of at least MinSessionKeyBytes; the empty string yields nil.
func key(name, v string, errs *[]error) []byte {
	if v == "" {
		return nil
	}
	b, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		b, err = base64.RawURLEncoding.DecodeString(v)
	}
	if err != nil || len(b) < MinSessionKeyBytes {
		*errs = append(*errs, fmt.Errorf("%s%s: must be base64 encoding at least %d bytes", prefix, name, MinSessionKeyBytes))
		return nil
	}
	return b
}

// MinSessionKeyBytes matches the minimum enforced by auth.NewSessionManager.
const MinSessionKeyBytes = 32

const maxSessionTTL = 24 * time.Hour

func (c Config) validate() []error {
	var errs []error
	for k, v := range map[string]string{"LISTEN_ADDR": c.ListenAddr, "METRICS_ADDR": c.MetricsAddr} {
		if _, _, err := net.SplitHostPort(v); err != nil {
			errs = append(errs, fmt.Errorf("%s%s: invalid address %q", prefix, k, v))
		}
	}
	if c.ListenAddr == c.MetricsAddr {
		errs = append(errs, fmt.Errorf("%sLISTEN_ADDR and %sMETRICS_ADDR must differ", prefix, prefix))
	}
	if (c.OIDCIssuer == "") != (c.OIDCClientID == "") {
		errs = append(errs, fmt.Errorf("%sOIDC_ISSUER and %sOIDC_CLIENT_ID must be set together", prefix, prefix))
	}
	if (c.CIJWTIssuer == "") != (c.CIJWTAudience == "") {
		errs = append(errs, fmt.Errorf("%sCI_JWT_ISSUER and %sCI_JWT_AUDIENCE must be set together", prefix, prefix))
	}
	if c.OIDCIssuer != "" {
		if c.OIDCClientSecret == "" {
			errs = append(errs, fmt.Errorf("%sOIDC_CLIENT_SECRET is required when OIDC is configured", prefix))
		}
		if c.SessionKey == nil {
			errs = append(errs, fmt.Errorf("%sSESSION_KEY is required when OIDC is configured", prefix))
		}
		if c.PublicURL == "" {
			errs = append(errs, fmt.Errorf("%sPUBLIC_URL is required when OIDC is configured", prefix))
		}
	}
	if c.PublicURL != "" {
		if u, err := url.Parse(c.PublicURL); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
			errs = append(errs, fmt.Errorf("%sPUBLIC_URL: must be an http(s) origin without path, got %q", prefix, c.PublicURL))
		}
	}
	if c.SessionKey == nil && len(c.SessionKeysPrevious) > 0 {
		errs = append(errs, fmt.Errorf("%sSESSION_KEYS_PREVIOUS requires %sSESSION_KEY", prefix, prefix))
	}
	if c.SessionTTL > maxSessionTTL {
		errs = append(errs, fmt.Errorf("%sSESSION_TTL: must not exceed %s", prefix, maxSessionTTL))
	}
	if c.CIJWTIssuer != "" && len(c.CIJWTNamespaces) == 0 {
		errs = append(errs, fmt.Errorf("%sCI_JWT_NAMESPACES is required when the CI JWT issuer is set", prefix))
	}
	return errs
}
