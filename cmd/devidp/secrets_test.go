//go:build devidp

package main

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/BlackWebWolf/yardlock/internal/devidp"
)

func TestGenSecrets(t *testing.T) {
	spec, err := os.Open("../../deploy/local/users.json")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = spec.Close() }()
	var out bytes.Buffer
	if err := genSecrets(spec, &out); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	tr := tar.NewReader(&out)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			if h.Mode != 0o600 {
				t.Errorf("%s mode %o", h.Name, h.Mode)
			}
			b, _ := io.ReadAll(tr)
			files[h.Name] = string(b)
		}
	}
	for _, want := range []string{"postgres/password", "migrate/dsn-owner", "migrate/dsn-scan", "gateway/dsn", "gateway/tokens.json",
		"gateway/session-key", "gateway/oci-token-key", "gateway/oidc-client-secret", "jobs/dsn", "scan/dsn", "scan/scan.key",
		"audit/anchor.key", "audit/dsn", "seaweed/s3.json", "devidp/config.json", "host/passwords", "host/tokens.env", "host/public.env"} {
		if files[want] == "" {
			t.Errorf("missing %s", want)
		}
	}
	if files["scan/dsn"] != files["migrate/dsn-scan"] || !strings.Contains(files["scan/dsn"], "yardlock_scan:") || files["gateway/dsn"] == files["scan/dsn"] {
		t.Errorf("role DSNs mixed up")
	}
	if files["scan/aws-credentials"] == files["gateway/aws-credentials"] || files["jobs/aws-credentials"] != files["gateway/aws-credentials"] {
		t.Errorf("S3 identities mixed up")
	}
	var cfg devidp.Config
	if err := json.Unmarshal([]byte(files["devidp/config.json"]), &cfg); err != nil || cfg.Issuer != "https://yardlock.localhost:8443/idp" || len(cfg.Users) != 7 {
		t.Fatalf("devidp config = %+v %v", cfg, err)
	}
	if _, err := devidp.New(cfg); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(files["devidp/config.json"], strings.Fields(files["host/passwords"])[1]) {
		t.Error("plaintext password in the IdP config")
	}
}
