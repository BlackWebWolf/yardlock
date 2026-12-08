package fakeupstream

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
)

const (
	TerraformNamespace = "yardlock"
	TerraformType      = "fake"
)

var (
	terraformVersions = []string{"1.0.0", "1.1.0", "2.0.0"}
	terraformPlatform = [][2]string{{"linux", "amd64"}, {"darwin", "arm64"}}
)

// Terraform is a fake Terraform provider registry. Versions 1.0.0 and 1.1.0
// are signed with key A, 2.0.0 with key B.
type Terraform struct {
	Server *httptest.Server
	URL    string
	// Tampered serves different zip bytes for a version while checksums stay original.
	Tampered switches
	dir      string
	keys     map[string]string
	tb       testing.TB
}

func NewTerraform(tb testing.TB) *Terraform {
	tb.Helper()
	t := &Terraform{dir: fixtureDir("terraform"), tb: tb}
	t.keys = map[string]string{
		"1.0.0": string(readFixture(tb, t.dir, "signing-key-a.pub.asc")),
		"1.1.0": string(readFixture(tb, t.dir, "signing-key-a.pub.asc")),
		"2.0.0": string(readFixture(tb, t.dir, "signing-key-b.pub.asc")),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/terraform.json", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]string{"providers.v1": "/v1/providers/"})
	})
	mux.HandleFunc("GET /v1/providers/{ns}/{typ}/versions", t.versions)
	mux.HandleFunc("GET /v1/providers/{ns}/{typ}/{version}/download/{os}/{arch}", t.download)
	mux.HandleFunc("GET /files/{version}/{name}", t.file)
	t.Server = httptest.NewServer(mux)
	t.URL = t.Server.URL
	tb.Cleanup(t.Server.Close)
	return t
}

func (t *Terraform) SetTampered(version string, on bool) { t.Tampered.set(version, on) }

func (t *Terraform) PublicKey(version string) string { return t.keys[version] }

func (t *Terraform) versions(w http.ResponseWriter, r *http.Request) {
	if !t.known(r) {
		http.NotFound(w, r)
		return
	}
	var vs []map[string]any
	for _, v := range terraformVersions {
		var ps []map[string]string
		for _, p := range terraformPlatform {
			ps = append(ps, map[string]string{"os": p[0], "arch": p[1]})
		}
		vs = append(vs, map[string]any{"version": v, "protocols": []string{"5.0"}, "platforms": ps})
	}
	writeJSON(w, map[string]any{"versions": vs})
}

func (t *Terraform) known(r *http.Request) bool {
	return r.PathValue("ns") == TerraformNamespace && r.PathValue("typ") == TerraformType
}

func (t *Terraform) download(w http.ResponseWriter, r *http.Request) {
	v, goos, arch := r.PathValue("version"), r.PathValue("os"), r.PathValue("arch")
	key, ok := t.keys[v]
	if !ok || !t.known(r) {
		http.NotFound(w, r)
		return
	}
	zipName := fmt.Sprintf("terraform-provider-fake_%s_%s_%s.zip", v, goos, arch)
	sumsName := fmt.Sprintf("terraform-provider-fake_%s_SHA256SUMS", v)
	sums := readFixture(t.tb, t.dir, v, sumsName)
	var shasum string
	for _, line := range bytes.Split(sums, []byte("\n")) {
		if f := bytes.Fields(line); len(f) == 2 && string(f[1]) == zipName {
			shasum = string(f[0])
		}
	}
	if shasum == "" {
		http.NotFound(w, r)
		return
	}
	kr, err := openpgp.ReadArmoredKeyRing(bytes.NewReader([]byte(key)))
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	base := t.URL + "/files/" + v + "/"
	writeJSON(w, map[string]any{
		"protocols":             []string{"5.0"},
		"os":                    goos,
		"arch":                  arch,
		"filename":              zipName,
		"download_url":          base + zipName,
		"shasums_url":           base + sumsName,
		"shasums_signature_url": base + sumsName + ".sig",
		"shasum":                shasum,
		"signing_keys": map[string]any{"gpg_public_keys": []map[string]string{{
			"key_id":          kr[0].PrimaryKey.KeyIdString(),
			"ascii_armor":     key,
			"trust_signature": "",
			"source":          "yardlock test",
			"source_url":      "",
		}}},
	})
}

func (t *Terraform) file(w http.ResponseWriter, r *http.Request) {
	v, name := r.PathValue("version"), r.PathValue("name")
	if _, ok := t.keys[v]; !ok || name != filepath.Base(name) {
		http.NotFound(w, r)
		return
	}
	b := readFixture(t.tb, t.dir, v, name)
	if t.Tampered.on(v) && filepath.Ext(name) == ".zip" {
		b = tamper(b)
	}
	_, _ = w.Write(b)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
