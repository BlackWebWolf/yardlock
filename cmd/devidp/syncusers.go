//go:build devidp

package main

import (
	"archive/tar"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/BlackWebWolf/yardlock/internal/devidp"
)

// syncUsers brings the users of an existing secrets tar (in) in line with the stack spec: users missing from the
// tar get a password and an API token, existing users get the spec's name, email and groups (password and token
// kept). Users no longer in the spec stay. Nothing is written to out when nothing changed.
func syncUsers(spec []byte, in io.Reader, out io.Writer) error {
	var st stackSpec
	dec := json.NewDecoder(bytes.NewReader(spec))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&st); err != nil {
		return fmt.Errorf("users spec: %w", err)
	}
	files := map[string]string{}
	tr := tar.NewReader(in)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			return err
		}
		files[strings.TrimPrefix(h.Name, "./")] = string(b)
	}
	var idp devidp.Config
	if err := json.Unmarshal([]byte(files["devidp/config.json"]), &idp); err != nil {
		return fmt.Errorf("devidp/config.json: %w", err)
	}
	var tokens []tokenEntry
	if err := json.Unmarshal([]byte(files["gateway/tokens.json"]), &tokens); err != nil {
		return fmt.Errorf("gateway/tokens.json: %w", err)
	}
	passwords, tokenEnv := files["host/passwords"], files["host/tokens.env"]
	changed := false
	for _, u := range st.Users {
		if u.Username == "" || strings.ContainsAny(u.Username, " \t\n=:") {
			return fmt.Errorf("invalid username %q", u.Username)
		}
		groups := u.Groups
		if groups == nil {
			groups = []string{}
		}
		i := slices.IndexFunc(idp.Users, func(x devidp.User) bool { return x.Username == u.Username })
		if i < 0 {
			pw := randString(18)
			idp.Users = append(idp.Users, devidp.User{Username: u.Username, Name: u.Name, Email: u.Email, Groups: groups, PasswordSHA256: sha(pw)})
			tok := "ylk_" + base64.RawURLEncoding.EncodeToString(randBytes(32))
			tokens = append(tokens, tokenEntry{SHA256: sha(tok), Subject: "oidc:" + u.Username, Display: u.Email, Groups: groups})
			passwords += fmt.Sprintf("%s %s\n", u.Username, pw)
			tokenEnv += fmt.Sprintf("%s_TOKEN=%s\n", strings.ToUpper(u.Username), tok)
			changed = true
			continue
		}
		x := &idp.Users[i]
		if x.Name != u.Name || x.Email != u.Email || !slices.Equal(x.Groups, groups) {
			x.Name, x.Email, x.Groups = u.Name, u.Email, groups
			changed = true
		}
		for j := range tokens {
			if t := &tokens[j]; t.Subject == "oidc:"+u.Username && (t.Display != u.Email || !slices.Equal(t.Groups, groups)) {
				t.Display, t.Groups = u.Email, groups
				changed = true
			}
		}
	}
	if !changed {
		return nil
	}
	idpJSON, _ := json.MarshalIndent(idp, "", "  ")
	files["devidp/config.json"] = string(idpJSON)
	tokJSON, _ := json.MarshalIndent(tokens, "", "  ")
	files["gateway/tokens.json"] = string(tokJSON)
	files["host/passwords"] = passwords
	files["host/tokens.env"] = tokenEnv
	files["clients/tokens.env"] = tokenEnv
	return writeSecretsTar(files, out)
}
