package config

import (
	"log/slog"
	"testing"
	"time"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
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
		{name: "bad level", env: map[string]string{"YARDLOCK_LOG_LEVEL": "loud"}, wantErr: true},
		{name: "bad addr", env: map[string]string{"YARDLOCK_LISTEN_ADDR": "nope"}, wantErr: true},
		{name: "same addr", env: map[string]string{"YARDLOCK_LISTEN_ADDR": ":1", "YARDLOCK_METRICS_ADDR": ":1"}, wantErr: true},
		{name: "bad duration", env: map[string]string{"YARDLOCK_SHUTDOWN_TIMEOUT": "-1s"}, wantErr: true},
		{name: "oidc partial", env: map[string]string{"YARDLOCK_OIDC_ISSUER": "https://x"}, wantErr: true},
		{name: "ci partial", env: map[string]string{"YARDLOCK_CI_JWT_AUDIENCE": "a"}, wantErr: true},
		{name: "oidc full", env: map[string]string{"YARDLOCK_OIDC_ISSUER": "https://x", "YARDLOCK_OIDC_CLIENT_ID": "c"}},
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
