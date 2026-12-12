//go:build devidp

package main

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/BlackWebWolf/yardlock/internal/devidp"
)

func untar(t *testing.T, b []byte) map[string]string {
	t.Helper()
	files := map[string]string{}
	tr := tar.NewReader(bytes.NewReader(b))
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return files
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			c, _ := io.ReadAll(tr)
			files[h.Name] = string(c)
		}
	}
}

func TestSyncUsers(t *testing.T) {
	full, err := os.ReadFile("../../deploy/local/users.json")
	if err != nil {
		t.Fatal(err)
	}
	var spec map[string]any
	if err := json.Unmarshal(full, &spec); err != nil {
		t.Fatal(err)
	}
	users := spec["users"].([]any)
	alice := users[0].(map[string]any)
	if alice["username"] != "alice" || !slices.Contains(alice["groups"].([]any), any("yardlock-seeders")) {
		t.Fatalf("alice should be in yardlock-seeders: %v", alice)
	}
	spec["users"] = users[:5]
	alice["groups"] = []any{"developers"}
	old, _ := json.Marshal(spec)

	var gen bytes.Buffer
	if err := genSecrets(bytes.NewReader(old), &gen); err != nil {
		t.Fatal(err)
	}
	before := untar(t, gen.Bytes())

	var synced bytes.Buffer
	if err := syncUsers(full, bytes.NewReader(gen.Bytes()), &synced); err != nil {
		t.Fatal(err)
	}
	after := untar(t, synced.Bytes())
	for name, body := range before {
		if name == "devidp/config.json" || name == "gateway/tokens.json" || name == "host/passwords" || strings.HasSuffix(name, "tokens.env") {
			continue
		}
		if after[name] != body {
			t.Errorf("%s changed", name)
		}
	}
	for _, n := range []string{"ALICE_TOKEN=", "FRANK_TOKEN=", "GRACE_TOKEN="} {
		if !strings.Contains(after["host/tokens.env"], n) || after["clients/tokens.env"] != after["host/tokens.env"] {
			t.Errorf("tokens.env lacks %s", n)
		}
	}
	if !strings.HasPrefix(after["host/tokens.env"], before["host/tokens.env"]) || !strings.HasPrefix(after["host/passwords"], before["host/passwords"]) {
		t.Error("existing passwords or tokens changed")
	}
	var toks []tokenEntry
	if err := json.Unmarshal([]byte(after["gateway/tokens.json"]), &toks); err != nil || len(toks) != 7 {
		t.Fatalf("tokens.json: %d %v", len(toks), err)
	}
	for _, tk := range toks {
		if tk.Subject == "oidc:alice" && !slices.Contains(tk.Groups, "yardlock-seeders") {
			t.Errorf("alice token groups %v", tk.Groups)
		}
	}
	var cfg devidp.Config
	if err := json.Unmarshal([]byte(after["devidp/config.json"]), &cfg); err != nil || len(cfg.Users) != 7 {
		t.Fatalf("config: %v", err)
	}
	if _, err := devidp.New(cfg); err != nil {
		t.Fatal(err)
	}

	var again bytes.Buffer
	if err := syncUsers(full, bytes.NewReader(synced.Bytes()), &again); err != nil || again.Len() != 0 {
		t.Fatalf("second sync wrote %d bytes, %v", again.Len(), err)
	}
}
