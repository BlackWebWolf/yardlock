package config

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func serveEnv(over map[string]string) map[string]string {
	m := map[string]string{
		"YARDLOCK_DATABASE_DSN": "postgres://x", "YARDLOCK_BLOB_BACKEND": "fs", "YARDLOCK_BLOB_FS_ROOT": "/tmp/b",
		"YARDLOCK_PUBLIC_URL": "https://y.example", "YARDLOCK_POLICY_FILE": "/p.yaml", "YARDLOCK_OCI_TOKEN_KEY": b64key(32),
	}
	for k, v := range over {
		m[k] = v
	}
	return m
}

func TestRequire(t *testing.T) {
	tests := []struct {
		name    string
		env     map[string]string
		role    Role
		wantErr string
	}{
		{"serve ok", serveEnv(nil), RoleServe, ""},
		{"serve needs blob backend", serveEnv(map[string]string{"YARDLOCK_BLOB_BACKEND": ""}), RoleServe, "BLOB_BACKEND"},
		{"oci needs auth", serveEnv(map[string]string{"YARDLOCK_OCI_TOKEN_KEY": ""}), RoleServe, "OCI_TOKEN_KEY"},
		{"oci anonymous explicit", serveEnv(map[string]string{"YARDLOCK_OCI_TOKEN_KEY": "", "YARDLOCK_OCI_ANONYMOUS_PULL": "true"}), RoleServe, ""},
		{"oci disabled", serveEnv(map[string]string{"YARDLOCK_OCI_TOKEN_KEY": "", "YARDLOCK_FORMATS": "npm,raw"}), RoleServe, ""},
		{"serve needs policy", serveEnv(map[string]string{"YARDLOCK_POLICY_FILE": ""}), RoleServe, "POLICY_FILE"},
		{"migrate needs dsn only", map[string]string{"YARDLOCK_DATABASE_DSN": "postgres://x"}, RoleMigrate, ""},
		{"scan needs key and scanners", serveEnv(nil), RoleScan, "SCAN_KEY_FILE"},
		{"scan ok", serveEnv(map[string]string{"YARDLOCK_SCAN_KEY_FILE": "/k", "YARDLOCK_SCANNERS": "noop"}), RoleScan, ""},
		{"scan role dsn alone", serveEnv(map[string]string{"YARDLOCK_DATABASE_DSN": "", "YARDLOCK_DATABASE_DSN_SCAN": "postgres://s",
			"YARDLOCK_SCAN_KEY_FILE": "/k", "YARDLOCK_SCANNERS": "noop"}), RoleScan, ""},
		{"gateway dsn missing", serveEnv(map[string]string{"YARDLOCK_DATABASE_DSN": "", "YARDLOCK_DATABASE_DSN_SCAN": "postgres://s"}),
			RoleServe, "YARDLOCK_DATABASE_DSN_GATEWAY"},
		{"audit needs dsn only", map[string]string{"YARDLOCK_DATABASE_DSN_AUDIT": "postgres://a"}, RoleAudit, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := Load(env(tt.env))
			if err != nil {
				t.Fatal(err)
			}
			err = c.Require(tt.role)
			if tt.wantErr == "" && err != nil || tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("err = %v, want %q", err, tt.wantErr)
			}
		})
	}
}

func TestDatabaseRoles(t *testing.T) {
	c, err := Load(env(map[string]string{"YARDLOCK_DATABASE_DSN": "postgres://all", "YARDLOCK_DATABASE_DSN_SCAN": "postgres://scan",
		"YARDLOCK_DATABASE_ROLE_SCAN": "ylk_scan"}))
	if err != nil {
		t.Fatal(err)
	}
	if c.DSN(RoleScan) != "postgres://scan" || c.DSN(RoleServe) != "postgres://all" || c.DSN(RoleMigrate) != "postgres://all" {
		t.Fatalf("dsn fallback: %q %q", c.DSN(RoleScan), c.DSN(RoleServe))
	}
	if c.DatabaseRoles != (DatabaseRoles{Gateway: "yardlock_gateway", Jobs: "yardlock_jobs", Scan: "ylk_scan", Audit: "yardlock_audit"}) || !c.DatabaseManageRoles {
		t.Fatalf("roles: %+v manage=%v", c.DatabaseRoles, c.DatabaseManageRoles)
	}
	for name, e := range map[string]map[string]string{
		"bad name":  {"YARDLOCK_DATABASE_ROLE_JOBS": "Jobs; DROP"},
		"duplicate": {"YARDLOCK_DATABASE_ROLE_JOBS": "yardlock_gateway"},
	} {
		if _, err := Load(env(e)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if c, err := Load(env(map[string]string{"YARDLOCK_DATABASE_MANAGE_ROLES": "false"})); err != nil || c.DatabaseManageRoles {
		t.Fatalf("manage roles off: %v %v", c.DatabaseManageRoles, err)
	}
}

func TestLoadValidation(t *testing.T) {
	for name, e := range map[string]map[string]string{
		"bad backend":     {"YARDLOCK_BLOB_BACKEND": "gcs"},
		"fs without root": {"YARDLOCK_BLOB_BACKEND": "fs"},
		"s3 no bucket":    {"YARDLOCK_BLOB_BACKEND": "s3"},
		"bad format":      {"YARDLOCK_FORMATS": "pypi"},
		"bad scanner":     {"YARDLOCK_SCANNERS": "clamav"},
		"bad trusted key": {"YARDLOCK_SCAN_TRUSTED_KEYS": "abcd"},
		"short oci key":   {"YARDLOCK_OCI_TOKEN_KEY": b64key(8)},
		"bad endpoints":   {"YARDLOCK_OCI_ENDPOINTS": "docker.io"},
		"bad bool":        {"YARDLOCK_OCI_ANONYMOUS_PULL": "maybe"},
		"value and file":  {"YARDLOCK_DATABASE_DSN": "x", "YARDLOCK_DATABASE_DSN_FILE": "/nonexistent"},
		"missing file":    {"YARDLOCK_DATABASE_DSN_FILE": "/nonexistent/dsn"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Load(env(e)); err == nil {
				t.Fatal("want error")
			}
		})
	}
}

func TestSecretFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "dsn")
	if err := os.WriteFile(p, []byte("postgres://from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(env(map[string]string{"YARDLOCK_DATABASE_DSN_FILE": p, "YARDLOCK_S3_ENDPOINT": "http://s3:8333"}))
	if err != nil {
		t.Fatal(err)
	}
	if c.DatabaseDSN != "postgres://from-file" || !c.S3PathStyle {
		t.Fatalf("%q %v", c.DatabaseDSN, c.S3PathStyle)
	}
}

// OCI upstream credentials are read by oci.EnvKeychain under per-host names.
var keychainVar = regexp.MustCompile(`^YARDLOCK_OCI_[A-Z0-9_]+_(USERNAME|PASSWORD)(_FILE)?$`)

func TestHelmEnvVarsKnown(t *testing.T) {
	known := EnvVars()
	if !slices.Contains(known, "YARDLOCK_DATABASE_DSN_FILE") || !slices.Contains(known, "YARDLOCK_CI_JWT_NAMESPACES") {
		t.Fatalf("EnvVars incomplete: %v", known)
	}
	re := regexp.MustCompile(`YARDLOCK_[A-Z0-9_]+`)
	root := filepath.Join("..", "..", "deploy", "helm", "yardlock")
	seen := 0
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		for _, v := range re.FindAllString(string(b), -1) {
			seen++
			if !slices.Contains(known, v) && !keychainVar.MatchString(v) {
				t.Errorf("%s: %s is not read by internal/config", p, v)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen == 0 {
		t.Fatal("no YARDLOCK_ variables found in the chart")
	}
}
