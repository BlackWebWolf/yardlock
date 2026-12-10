//go:build devidp

package devidp

import (
	"crypto/sha256"
	"encoding/base64"
	"html/template"
	"net/http"
	"strings"
)

// Tokens are copied from web/src/styles/tokens.css; the dev IdP never imports the web bundle.
const loginCSS = `
:root{color-scheme:light dark;--font-sans:ui-sans-serif,system-ui,-apple-system,'Segoe UI',Roboto,'Helvetica Neue',Arial,sans-serif;--font-mono:ui-monospace,'SF Mono',SFMono-Regular,Menlo,Consolas,monospace;
--text-xs:.75rem;--text-sm:.8125rem;--text-md:.875rem;--text-lg:1rem;--text-xl:1.25rem;--text-2xl:1.5rem;
--space-1:.25rem;--space-2:.5rem;--space-3:.75rem;--space-4:1rem;--space-5:1.5rem;--space-6:2rem;--space-7:3rem;
--radius-sm:4px;--radius:6px;--radius-lg:10px;--radius-full:999px;
--bg:light-dark(#f7f7f8,#0e1013);--surface:light-dark(#fff,#16181d);--surface-2:light-dark(#f3f4f6,#1c1f25);--surface-hover:light-dark(#f0f1f3,#20242b);
--border:light-dark(#e3e5e8,#2a2e36);--border-strong:light-dark(#cdd1d6,#3a3f49);--text:light-dark(#16181d,#eceef1);--text-muted:light-dark(#5b616b,#a0a6b0);
--accent:light-dark(#4f46e5,#8b8cf6);--accent-hover:light-dark(#4338ca,#a3a4f8);--accent-ink:light-dark(#fff,#0e1013);--accent-soft:light-dark(#eef0ff,#23244a);--accent-soft-ink:light-dark(#3730a3,#c7c8fb);--focus:light-dark(#4f46e5,#a3a4f8);
--warn:light-dark(#a15c07,#fbbf24);--warn-bg:light-dark(#fff8eb,#2d2410);--warn-border:light-dark(#f1d7a6,#5a4517);
--danger:light-dark(#c62828,#f87171);--danger-bg:light-dark(#fff1f1,#321719);--danger-border:light-dark(#f4c4c4,#5c2528);
--shadow-sm:0 1px 2px light-dark(rgb(16 24 40/.06),rgb(0 0 0/.4));--ease:cubic-bezier(.2,0,0,1)}
*{box-sizing:border-box}
body{margin:0;font-family:var(--font-sans);font-size:var(--text-md);line-height:1.5;color:var(--text);background:var(--bg)}
h1,h2{margin:0;line-height:1.25;font-weight:600}
h1{font-size:var(--text-2xl);letter-spacing:-.02em}
h2{font-size:var(--text-xl)}
p{margin:0}
code{font-family:var(--font-mono);font-size:.92em;background:var(--surface-2);border:1px solid var(--border);border-radius:var(--radius-sm);padding:0 .3em}
:focus-visible{outline:2px solid var(--focus);outline-offset:2px;border-radius:var(--radius-sm)}
.login{min-height:100vh;display:grid;place-items:center;padding:var(--space-4)}
.login-panel{width:min(56rem,100%);display:grid;grid-template-columns:minmax(0,1.1fr) minmax(0,1fr);gap:var(--space-7);align-items:center}
.login-intro{display:flex;flex-direction:column;gap:var(--space-3)}
.brand-mark{display:grid;place-items:center;width:2.75rem;height:2.75rem;border-radius:var(--radius-lg);background:var(--accent);color:var(--accent-ink)}
.login-intro h1{margin-top:var(--space-2)}
.login-tagline{font-size:var(--text-lg);max-width:26rem}
.hint{color:var(--text-muted);font-size:var(--text-sm)}
.badge{align-self:flex-start;display:inline-flex;align-items:center;gap:.4rem;padding:.15rem .6rem;border:1px solid var(--warn-border);background:var(--warn-bg);color:var(--warn);border-radius:var(--radius-full);font-size:var(--text-sm);font-weight:600}
.card{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius-lg);box-shadow:var(--shadow-sm);padding:var(--space-6);display:flex;flex-direction:column;gap:var(--space-4)}
.alert{display:flex;gap:var(--space-3);align-items:flex-start;padding:var(--space-3);border:1px solid var(--danger-border);background:var(--danger-bg);border-radius:var(--radius)}
.alert svg{flex:none;color:var(--danger);margin-top:.1rem}
.alert p{margin-top:var(--space-1);color:var(--text-muted)}
form{display:flex;flex-direction:column;gap:var(--space-4)}
.field{display:flex;flex-direction:column;gap:var(--space-1);font-weight:500}
input[type=text],input[type=password]{width:100%;min-height:2.125rem;padding:.4rem .65rem;border:1px solid var(--border-strong);border-radius:var(--radius);background:var(--surface);color:var(--text);font:inherit;font-weight:400;box-shadow:var(--shadow-sm) inset}
input:focus-visible{outline:none;border-color:var(--focus);box-shadow:0 0 0 3px color-mix(in srgb,var(--focus) 28%,transparent)}
[aria-invalid=true]{border-color:var(--danger)!important}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:.4rem;height:2.5rem;width:100%;padding:0 .8rem;border-radius:var(--radius);border:1px solid var(--accent);background:var(--accent);color:var(--accent-ink);font:inherit;font-weight:500;cursor:pointer;box-shadow:var(--shadow-sm);transition:background 120ms var(--ease)}
.btn:hover{background:var(--accent-hover);border-color:var(--accent-hover)}
fieldset{border:0;margin:0;padding:0}
legend{padding:0;margin-bottom:var(--space-2);font-weight:500}
.users{display:flex;flex-wrap:wrap;gap:var(--space-2);list-style:none;margin:0;padding:0}
.chip{display:inline-flex;flex-direction:column;align-items:flex-start;padding:.3rem .7rem;border:1px solid var(--border-strong);border-radius:var(--radius);background:var(--surface);color:var(--text);font:inherit;text-align:left;cursor:pointer}
.chip:hover{background:var(--surface-hover)}
.chip strong{font-weight:600}
.chip span{font-size:var(--text-xs);color:var(--text-muted)}
.chip[aria-pressed=true]{background:var(--accent-soft);border-color:var(--accent);color:var(--accent-soft-ink)}
.chip[aria-pressed=true] span{color:var(--accent-soft-ink)}
@media (max-width:760px){.login-panel{grid-template-columns:minmax(0,1fr);gap:var(--space-5)}}
`

const loginJS = `(function () {
  var input = document.getElementById('username');
  var chips = document.querySelectorAll('.chip');
  function mark() {
    chips.forEach(function (c) { c.setAttribute('aria-pressed', String(c.dataset.user === input.value)); });
  }
  chips.forEach(function (c) {
    c.addEventListener('click', function () {
      input.value = c.dataset.user;
      mark();
      document.getElementById('password').focus();
    });
  });
  input.addEventListener('input', mark);
  mark();
})();
`

var loginCSP = func() string {
	h := sha256.Sum256([]byte(loginCSS))
	return "default-src 'none'; style-src 'sha256-" + base64.StdEncoding.EncodeToString(h[:]) +
		"'; script-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
}()

var loginPage = template.Must(template.New("login").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Yardlock dev login</title><style>` + loginCSS + `</style></head>
<body><main class="login"><div class="login-panel">
<section class="login-intro" aria-labelledby="login-h">
<span class="brand-mark"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></svg></span>
<h1 id="login-h">Yardlock</h1>
<p class="login-tagline">The approval gateway for the packages and images your builds pull.</p>
<p class="badge" role="note"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3 2 20h20L12 3z"/><path d="M12 10v4M12 17h.01"/></svg>Development identity provider &mdash; local testing only</p>
<p class="hint">Passwords are in <code>deploy/local/.state/passwords</code>.</p>
</section>
<section class="card" aria-labelledby="signin-h">
<h2 id="signin-h">Sign in</h2>
{{if .Error}}<div class="alert" role="alert"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 8v5M12 16h.01"/></svg><div><strong>Sign-in failed</strong><p>{{.Error}}</p></div></div>{{end}}
<form method="post" action="authorize">
{{range $k, $v := .Params}}<input type="hidden" name="{{$k}}" value="{{$v}}">{{end}}
<fieldset><legend>Test users</legend><ul class="users">
{{range .Users}}<li><button type="button" class="chip" data-user="{{.Username}}" aria-pressed="false"><strong>{{.Username}}</strong><span>{{.Role}}</span></button></li>
{{end}}</ul></fieldset>
<label class="field" for="username">Username<input id="username" name="username" type="text" autocomplete="username" autocapitalize="none" spellcheck="false" value="{{.Username}}" required{{if .Error}} aria-invalid="true"{{else}} autofocus{{end}}></label>
<label class="field" for="password">Password<input id="password" name="password" type="password" autocomplete="current-password" required{{if .Error}} aria-invalid="true" autofocus{{end}}></label>
<button type="submit" class="btn">Sign in</button>
</form>
<p class="hint">Local development only. Never use these accounts anywhere else.</p>
</section></div></main>
<script src="login.js"></script></body></html>`))

type loginUser struct{ Username, Role string }

// roleOf takes the parenthesised part of "Bob (sandbox + staging approver)", falling back to the groups.
func roleOf(u User) string {
	if i, j := strings.Index(u.Name, "("), strings.LastIndex(u.Name, ")"); i >= 0 && j > i {
		return strings.TrimSpace(u.Name[i+1 : j])
	}
	return strings.Join(u.Groups, ", ")
}

func loginScript(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	_, _ = w.Write([]byte(loginJS))
}
