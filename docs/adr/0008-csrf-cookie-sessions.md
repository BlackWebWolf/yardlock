# ADR 0008: CSRF defence for cookie sessions

Status: accepted (decision only; implemented with the API handlers)

## Context
The UI authenticates with the `yardlock_session` cookie (HttpOnly, Secure, SameSite=Lax) set by
`/auth/callback`. Approvals, revocations and promotions are state-changing POSTs, so a cross-site
page must not be able to trigger them with the user's cookie. SameSite=Lax blocks cross-site POSTs
in current browsers but not same-site ones (sibling subdomains) or older clients.

## Decision
SameSite=Lax cookie plus a required custom header:

- Every POST/PUT/PATCH/DELETE authenticated by the session cookie must carry
  `X-Yardlock-CSRF` with a non-empty value (the UI sends `1`); otherwise 403 `forbidden`.
  A cross-origin page cannot set a custom header without a CORS preflight, which Yardlock never
  approves (no CORS allow-list for credentials).
- Requests authenticated by `Authorization: Bearer` (CI JWT, API tokens) are exempt: they carry
  no ambient credential. If both are present, the bearer wins and the cookie is ignored.
- GET/HEAD never change state; `/auth/login` and `/auth/callback` are GETs protected by OIDC state.
- `POST /auth/logout` follows the same rule.
- Additionally, reject cookie-authenticated unsafe requests whose `Origin` (or `Referer` when
  `Origin` is absent) is present and not the configured public origin.

## Amendment 2026-12-09 (F20): server-side sessions
The cookie no longer carries claims. It holds a random 256-bit session id plus an HMAC under the session key
(previous keys still verify); Postgres stores the id's SHA-256 with subject, groups, lifetime and an
AES-GCM-sealed IdP refresh token. A request is accepted only while the row is not revoked, before its absolute
expiry (12 h) and within the idle timeout (1 h). Groups are re-read from the IdP at most every 5 minutes; the
IdP refusing the refresh ends the session. `POST /auth/logout`, `POST /me/sessions/revoke-all` and
`POST /admin/sessions/revoke` revoke rows and are audited. CSRF rules above are unchanged.

## Consequences
- ~~No token state to store or rotate~~ (superseded by the amendment); the UI's fetch wrapper adds one header.
- Relies on the server never answering CORS preflights with credentials allowed; that is a
  configuration invariant to test.
- A same-origin XSS defeats this, as it defeats every CSRF scheme.
