// Package config loads server configuration from YARDLOCK_* environment variables.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"time"
)

type Config struct {
	ListenAddr      string
	MetricsAddr     string
	DatabaseDSN     string
	S3Bucket        string
	S3Endpoint      string
	S3Region        string
	LogLevel        slog.Level
	OIDCIssuer      string
	OIDCClientID    string
	CIJWTIssuer     string
	CIJWTAudience   string
	ShutdownTimeout time.Duration
	RequestTimeout  time.Duration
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
		ListenAddr:      get("LISTEN_ADDR", ":8080"),
		MetricsAddr:     get("METRICS_ADDR", ":9090"),
		DatabaseDSN:     get("DATABASE_DSN", ""),
		S3Bucket:        get("S3_BUCKET", ""),
		S3Endpoint:      get("S3_ENDPOINT", ""),
		S3Region:        get("S3_REGION", "us-east-1"),
		OIDCIssuer:      get("OIDC_ISSUER", ""),
		OIDCClientID:    get("OIDC_CLIENT_ID", ""),
		CIJWTIssuer:     get("CI_JWT_ISSUER", ""),
		CIJWTAudience:   get("CI_JWT_AUDIENCE", ""),
		ShutdownTimeout: dur("SHUTDOWN_TIMEOUT", 30*time.Second),
		RequestTimeout:  dur("REQUEST_TIMEOUT", 60*time.Second),
	}
	if err := c.LogLevel.UnmarshalText([]byte(get("LOG_LEVEL", "info"))); err != nil {
		errs = append(errs, fmt.Errorf("%sLOG_LEVEL: %w", prefix, err))
	}
	errs = append(errs, c.validate()...)
	return c, errors.Join(errs...)
}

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
	return errs
}
