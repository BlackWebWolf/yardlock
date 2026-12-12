//go:build devidp

package main

import (
	"archive/tar"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/devidp"
)

// stackSpec is deploy/local/users.json: the public URL, the OIDC client id and the dev users.
type stackSpec struct {
	PublicURL string `json:"public_url"`
	ClientID  string `json:"client_id"`
	Users     []struct {
		Username string   `json:"username"`
		Name     string   `json:"name"`
		Email    string   `json:"email"`
		Groups   []string `json:"groups"`
	} `json:"users"`
}

type tokenEntry struct {
	SHA256  string   `json:"sha256"`
	Subject string   `json:"subject"`
	Display string   `json:"display"`
	Groups  []string `json:"groups"`
}

type s3Identity struct {
	Name        string           `json:"name"`
	Credentials []map[string]any `json:"credentials"`
	Actions     []string         `json:"actions"`
}

const (
	bucket   = "yardlock"
	database = "yardlock"
	pgHost   = "postgres:5432"
)

// genSecrets reads the stack spec and writes every secret of the local stack as a tar stream: one
// directory per consumer (mounted read-only into that container only) plus host/ for the developer.
func genSecrets(in io.Reader, out io.Writer) error {
	var spec stackSpec
	dec := json.NewDecoder(in)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&spec); err != nil {
		return fmt.Errorf("users spec: %w", err)
	}
	if spec.PublicURL == "" || spec.ClientID == "" || len(spec.Users) == 0 {
		return errors.New("users spec needs public_url, client_id and users")
	}
	files := map[string]string{}
	put := func(path, content string) { files[path] = content }

	ownerPW := randString(24)
	put("postgres/password", ownerPW)
	roles := map[string]string{}
	for _, r := range []string{"gateway", "jobs", "scan", "audit"} {
		roles[r] = randString(24)
	}
	dsn := func(user, pw string) string {
		return (&url.URL{Scheme: "postgres", User: url.UserPassword(user, pw), Host: pgHost, Path: database, RawQuery: "sslmode=disable"}).String()
	}
	put("migrate/dsn-owner", dsn("yardlock_owner", ownerPW))
	for r, pw := range roles {
		d := dsn("yardlock_"+r, pw)
		put("migrate/dsn-"+r, d)
		put(r+"/dsn", d)
	}

	var identities []s3Identity
	for _, id := range []struct {
		name    string
		actions []string
		dirs    []string
	}{
		{"app", []string{"Read", "Write", "List", "Tagging"}, []string{"gateway", "jobs"}},
		{"scan", []string{"Read", "List"}, []string{"scan"}},
		{"audit", []string{"Read", "Write", "List"}, []string{"audit"}},
	} {
		ak, sk := "YL"+strings.ToUpper(hex.EncodeToString(randBytes(9))), randString(30)
		var acts []string
		for _, a := range id.actions {
			acts = append(acts, a+":"+bucket)
		}
		identities = append(identities, s3Identity{Name: id.name, Actions: acts,
			Credentials: []map[string]any{{"accessKey": ak, "secretKey": sk}}})
		for _, d := range id.dirs {
			put(d+"/aws-credentials", fmt.Sprintf("[default]\naws_access_key_id = %s\naws_secret_access_key = %s\n", ak, sk))
		}
	}
	s3cfg, _ := json.MarshalIndent(map[string]any{"identities": identities}, "", "  ")
	put("seaweed/s3.json", string(s3cfg))

	put("gateway/session-key", base64.StdEncoding.EncodeToString(randBytes(32)))
	put("gateway/oci-token-key", base64.StdEncoding.EncodeToString(randBytes(32)))
	clientSecret := randString(32)
	put("gateway/oidc-client-secret", clientSecret)

	scanPub, scanSeed := ed25519Key()
	put("scan/scan.key", scanSeed)
	anchorPub, anchorSeed := ed25519Key()
	put("audit/anchor.key", anchorSeed)
	put("host/public.env", fmt.Sprintf("YARDLOCK_SCAN_TRUSTED_KEYS=%s\nYARDLOCK_AUDIT_ANCHOR_TRUSTED_KEYS=%s\n", scanPub, anchorPub))

	idp := devidp.Config{Issuer: strings.TrimRight(spec.PublicURL, "/") + "/idp", ClientID: spec.ClientID,
		ClientSecretSHA256: sha(clientSecret), RedirectURIs: []string{strings.TrimRight(spec.PublicURL, "/") + "/auth/callback"}}
	var tokens []tokenEntry
	var passwords, tokenEnv strings.Builder
	for _, u := range spec.Users {
		if u.Username == "" || strings.ContainsAny(u.Username, " \t\n=:") {
			return fmt.Errorf("invalid username %q", u.Username)
		}
		pw := randString(18)
		idp.Users = append(idp.Users, devidp.User{Username: u.Username, Name: u.Name, Email: u.Email, Groups: u.Groups, PasswordSHA256: sha(pw)})
		tok := "ylk_" + base64.RawURLEncoding.EncodeToString(randBytes(32))
		tokens = append(tokens, tokenEntry{SHA256: sha(tok), Subject: "oidc:" + u.Username, Display: u.Email, Groups: u.Groups})
		fmt.Fprintf(&passwords, "%s %s\n", u.Username, pw)
		fmt.Fprintf(&tokenEnv, "%s_TOKEN=%s\n", strings.ToUpper(u.Username), tok)
	}
	idpJSON, _ := json.MarshalIndent(idp, "", "  ")
	put("devidp/config.json", string(idpJSON))
	tokJSON, _ := json.MarshalIndent(tokens, "", "  ")
	put("gateway/tokens.json", string(tokJSON))
	put("host/passwords", passwords.String())
	put("host/tokens.env", tokenEnv.String())
	put("clients/tokens.env", tokenEnv.String())
	return writeSecretsTar(files, out)
}

// writeSecretsTar writes files as a tar stream: a 0700 directory per first path element, files 0600.
func writeSecretsTar(files map[string]string, out io.Writer) error {
	tw := tar.NewWriter(out)
	now := time.Now()
	dirs := map[string]bool{}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		if d, _, _ := strings.Cut(name, "/"); !dirs[d] {
			dirs[d] = true
			if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: d + "/", Mode: 0o700, ModTime: now}); err != nil {
				return err
			}
		}
		body := files[name]
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0o600, Size: int64(len(body)), ModTime: now}); err != nil {
			return err
		}
		if _, err := io.WriteString(tw, body); err != nil {
			return err
		}
	}
	return tw.Close()
}

func ed25519Key() (pubHex, seedHex string) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return hex.EncodeToString(pub), hex.EncodeToString(priv.Seed())
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

// randString is URL- and DSN-safe.
func randString(n int) string {
	return base64.RawURLEncoding.EncodeToString(randBytes(n))
}

func sha(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
