//go:build devidp

package devidp

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestLoginPage(t *testing.T) {
	p, err := New(Config{Issuer: "http://idp.test", ClientID: "app", ClientSecretSHA256: sum("s"), RedirectURIs: []string{"https://app.test/cb"},
		Users: []User{
			{Username: "bob", Name: "Bob (sandbox + staging approver)", PasswordSHA256: sum("pw")},
			{Username: "eve", Name: "Eve", Groups: []string{"admins", "auditors"}, PasswordSHA256: sum("pw2")},
		}})
	if err != nil {
		t.Fatal(err)
	}
	h := p.Handler()
	q := url.Values{"client_id": {"app"}, "redirect_uri": {"https://app.test/cb"}, "response_type": {"code"}, "scope": {"openid"},
		"code_challenge": {"c"}, "code_challenge_method": {"S256"}}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/authorize?"+q.Encode(), nil))
	body := rec.Body.String()
	for _, want := range []string{"Development identity provider", `data-user="bob"`, "sandbox &#43; staging approver", `data-user="eve"`,
		"admins, auditors", `autocomplete="username"`, `autocomplete="current-password"`, `<script src="login.js">`} {
		if !strings.Contains(body, want) {
			t.Errorf("login page lacks %q", want)
		}
	}
	if strings.Contains(body, `role="alert"`) || strings.Contains(body, sum("pw")) {
		t.Error("clean page shows an error or a password hash")
	}
	csp := rec.Header().Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "script-src 'self'", "style-src 'sha256-", "form-action 'self'", "frame-ancestors 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP %q lacks %q", csp, want)
		}
	}
	if strings.Contains(csp, "unsafe-inline") {
		t.Error("CSP allows unsafe-inline")
	}

	form := url.Values{"username": {"bob"}, "password": {"wrong"}}
	for k, v := range q {
		form[k] = v
	}
	req := httptest.NewRequest(http.MethodPost, "/authorize", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	body = rec.Body.String()
	if rec.Code != http.StatusUnauthorized || !strings.Contains(body, `role="alert"`) || !strings.Contains(body, "Unknown user or wrong password.") ||
		!strings.Contains(body, `value="bob"`) {
		t.Errorf("error page = %d %s", rec.Code, body)
	}

	js := httptest.NewRecorder()
	h.ServeHTTP(js, httptest.NewRequest(http.MethodGet, "/login.js", nil))
	if js.Code != http.StatusOK || !strings.HasPrefix(js.Header().Get("Content-Type"), "text/javascript") || js.Header().Get("Content-Security-Policy") == "" {
		t.Errorf("login.js = %d %v", js.Code, js.Header())
	}
}
