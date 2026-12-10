# Google sign-in, providers and group assignments

Yardlock can offer several sign-in providers on the login page. The `YARDLOCK_OIDC_*` variables stay provider
`default`; more providers come from `YARDLOCK_AUTH_PROVIDERS_FILE` (chart `config.authProviders`). This runbook sets up
**Sign in with Google**, for a Google Workspace organisation or for any Google account (personal Gmail included), and
explains where users' groups come from.

## How it behaves

- Signing in (authentication) and access (authorization) are separate. A google provider sets exactly one of:
  - `allowed_hosted_domains`: only Workspace accounts of these domains; the ID token's `hd` claim (not the `hd`
    request hint) must be one of them. Consumer accounts (gmail.com) have no `hd` and are refused.
  - `allow_any_account: true`: any Google account, consumer or Workspace. An explicit opt-in; `require_group` cannot
    be turned off with it.

  Neither or both refuses to load. `allowed_emails: [...]` (optional, any provider kind) narrows sign-in to those
  verified emails. `email_verified` must be true for Google, always.
- Access comes only from groups. A sign-in with no group at all gets **no session**: the login page says "Signed in
  as <email>. An administrator must grant access", and the attempt is recorded as an **access request** (provider,
  subject, verified email, name, first/last attempt, attempt count). Admins see them under *Waiting for access* on
  the *Users & groups* page and grant a group (reason required, audited) or dismiss (audited; later attempts stay
  hidden). Nobody is emailed. At most 500 requests are kept (dismissed ones, then the oldest, are dropped first);
  the callback is limited to 20 per minute per client IP and request writes to 30 per minute overall. Set
  `config.trustedProxies` (`YARDLOCK_TRUSTED_PROXIES`) to your ingress/load balancer CIDRs so the per-IP limit sees
  the real client.
- Google tokens carry no groups. A user's groups are the union of:
  - **assigned**: given by an admin on the *Users & groups* page (or the `/api/v1/admin/users` API). Assignments
    belong to the identity, provider + Google's stable `sub`, not to the email. Pre-assigning by email still works:
    the first sign-in with that verified email binds the assignment to its `sub`. From then on an email change at
    Google keeps the groups, and a different account that later gets the same address (Workspace addresses can be
    reused; Gmail addresses cannot) does not inherit them. The default source for Google.
  - **static** (optional seed): `groups.static_file`, a YAML mapping of emails and domains to groups.
  - **idp** (optional): `groups.google_workspace`, Google groups read through the Cloud Identity API.
- `require_group` (default `true` for google and for `allow_any_account`): a user with no group gets no session
  and an access request instead (see above).
- Sessions remember their provider. Every 5 minutes (`YARDLOCK_SESSION_GROUP_RECHECK`) the gateway refreshes the
  Google token (refresh token from `access_type=offline` + `prompt=consent`; Google never issues one for
  `offline_access`) and re-resolves the groups: a user removed from the mapping, the Workspace group or the
  assignments, or whose account left the domain, loses access then. Removing an *assigned* group takes effect at once
  (the group is dropped from live sessions and the re-check is forced).
- Subjects are `idp:<provider-id>:<sub>` (the `default` provider keeps `oidc:<sub>`), so the same person signing in
  through two providers is two identities.

## 1. Create the OAuth client (Google Cloud console)

Do this in the Google Cloud project your organisation uses for internal tools; you need the project's
"OAuth config editor" (or owner) role.

1. **Google Auth Platform → Branding / Audience**: user type **Internal** (only accounts of your Workspace
   organisation can consent). App name "Yardlock", support email, your logo optional. Scopes: `openid`, `email`,
   `profile` only (all non-sensitive; no verification needed).
2. **Clients → Create client**: type **Web application**, name "Yardlock".
   - Authorized JavaScript origins: none needed.
   - Authorized redirect URIs: `https://<yardlock host>/auth/callback` (exactly `YARDLOCK_PUBLIC_URL` +
     `/auth/callback`). For the local stack see section 4 (Google rejects `.localhost`); a separate client for
     local use is cleaner.
3. Copy the client id (`<number>-<id>.apps.googleusercontent.com`) and the client secret. Store the secret in your
   secret manager; it never goes into values files or Git. A new client can take about 5 minutes to work; until then
   Google answers `invalid_client`.

An Internal consent screen limits who can consent; Yardlock still checks `hd` itself, so a misconfigured (External)
consent screen does not open the door. With `allow_any_account` the consent screen must be **External** (see section 4).

Yardlock requests only the scopes `openid email profile`, with `access_type=offline` and `prompt=consent` so Google
issues a refresh token for the 5-minute group re-check (Google refuses `offline_access`). Because every sign-in asks
for consent, every sign-in issues a new refresh token; Google keeps at most 100 per account and client and silently
invalidates the oldest, which only matters to someone with more than 100 parallel sessions.

## 2. Configure Yardlock

Providers file (chart: `config.authProviders`, rendered to `/etc/yardlock/auth/providers.yaml`):

```yaml
providers:
  - id: google                      # [a-z][a-z0-9-]*, appears in subjects and audit events; do not rename later
    name: Google                    # button label is always "Sign in with Google" for kind google
    kind: google
    client_id: 1234567890-abc.apps.googleusercontent.com
    client_secret_file: /var/run/yardlock/auth/google-client-secret
    allowed_hosted_domains: [example.com]   # Workspace only; or instead: allow_any_account: true
    # allowed_emails: [alice@example.com]   # optional: only these verified emails may sign in
    # require_group: true           # default for google; cannot be false with allow_any_account
    # groups:
    #   static_file: /etc/yardlock/auth/static-groups.yaml
    #   google_workspace:           # optional, see below
    #     credentials_file: /var/run/yardlock/auth/google-workspace.json
    #     groups: {yardlock-prod-approvers@example.com: prod-approvers}
```

Helm:

```yaml
config:
  oidc: {displayName: "Acme SSO"}   # label of the existing default provider, if any
  adminGroups: [platform-admins]    # who may assign groups, admin included (never their own)
  memberGroups: [developers]        # basic access (sign in, read, request) for people who approve nothing
  authProviders: [ ...as above... ]
  staticGroups: {}                  # optional seed: {users: {alice@example.com: [prod-approvers]}, domains: {example.com: [developers]}}
secrets:
  authProviders: {name: yardlock-auth}  # Secret with key google-client-secret (and google-workspace.json)
```

The gateway refuses to start when a google `client_id` does not look like `<number>-<id>.apps.googleusercontent.com`,
when it or the secret still contains a `<placeholder>`, or when the secret file is missing or empty.

Create the Secret out of band, e.g. `kubectl create secret generic yardlock-auth --from-file=google-client-secret=…`.
The gateway needs egress to `accounts.google.com`, `oauth2.googleapis.com`, `www.googleapis.com` (JWKS) and, with
Workspace groups, `cloudidentity.googleapis.com`. Restart the gateway after changing the providers file; the static
groups file is re-read on change.

Assignable groups are the names the configuration uses: `memberGroups`, feed `approver_groups` (including `ai-tooling`
style plugin approvers, listed only once a feed names them), `revokerGroups`, `ciJwt.groups`, `auditGroups` and
`adminGroups`. With `require_group` a person who only requests packages still needs a group: set `memberGroups`.
Admins tick any number of groups per person with one reason; granting admin asks for confirmation, and the last admin
who can sign in cannot be removed.

## 3. Optional: Google Workspace groups

1. Create a service account in the same project (no keys if you can use workload identity federation; otherwise one
   JSON key, rotated like any secret). It needs no project IAM role.
2. In the Admin console → Account → Admin roles, give the service account the **Groups Reader** role.
3. Enable the **Cloud Identity API** in the project.
4. Mount the credentials (`type: service_account` JSON key or `type: external_account` workload identity config) and
   list in `groups` which Google groups grant which Yardlock group; unlisted groups grant nothing. Nested membership
   counts (`searchTransitiveGroups`). Only the read-only scope `cloud-identity.groups.readonly` is requested.

## 4. Try it on the local stack

Google rejects redirect URIs whose host is not under a public top-level domain ("must end with a public top-level
domain"), so `https://yardlock.localhost:8443/auth/callback` cannot be registered. Use a name under a domain you own,
for example `yardlock.blackwebwolf.pl`, pointed at your own machine through `/etc/hosts` (no public DNS record is
needed unless you also use a tunnel, see docs/runbooks/local.md):

```sh
echo '127.0.0.1 yardlock.blackwebwolf.pl s3.yardlock.blackwebwolf.pl' | sudo tee -a /etc/hosts   # by hand
YARDLOCK_LOCAL_HOST=yardlock.blackwebwolf.pl make local-up   # saved; later runs keep it
```

In the OAuth client (section 1):

- Authorized redirect URI: `https://yardlock.blackwebwolf.pl:8443/auth/callback` (with the default port; behind a
  tunnel with `YARDLOCK_LOCAL_PUBLIC_PORT=443` it is `https://yardlock.blackwebwolf.pl/auth/callback`).
- Authorized JavaScript origins: not needed; Yardlock does the code flow on the server. Add
  `https://yardlock.blackwebwolf.pl:8443` only if the console insists.
- If the console asks for authorized domains on the consent screen, add `blackwebwolf.pl`.

Consent screen user type:

- **Internal** (Workspace only): any account of your organisation can sign in at once, no test-user list and no
  verification. The right choice when the Workspace that owns `hd` is yours.
- **External, publishing status Testing**: only accounts you add as test users (up to 100) can sign in, with an
  "unverified app" warning. For Testing apps Google expires a test user's authorization, and with it the refresh
  token, seven days after consent, *unless* the app requests only name, email and profile scopes; Yardlock requests
  only `openid email profile`, so its refresh tokens do not expire after 7 days and the 5-minute re-check keeps
  working (developers.google.com/identity/protocols/oauth2, "Refresh token expiration"; Google Cloud help "Manage
  App Audience", checked 2026-12-10). Add any other scope and users are logged out within a week. With
  `allowed_hosted_domains` test users must be Workspace accounts; for gmail.com use `allow_any_account` below.

The dev IdP stays the default provider; the Google button appears only when a provider file is present. Set the
values as shell variables first; the heredoc expands them, so nothing is left as a placeholder (and the gateway refuses
`<...>` values anyway). The secret is read without echoing it.

### Workspace account

```sh
CLIENT_ID=1234567890-abc123.apps.googleusercontent.com   # from the console, section 1
DOMAIN=example.com                                       # your Workspace domain
read -rs -p 'Client secret: ' CLIENT_SECRET; echo
mkdir -p deploy/local/.state/auth
printf '%s' "$CLIENT_SECRET" > deploy/local/.state/auth/google-client-secret
cat > deploy/local/.state/auth/providers.yaml <<EOF
providers:
  - id: google
    name: Google
    kind: google
    client_id: $CLIENT_ID
    client_secret_file: /etc/yardlock/auth/google-client-secret
    allowed_hosted_domains: [$DOMAIN]
EOF
chmod 0644 deploy/local/.state/auth/*   # the gateway runs as uid 65532
echo YARDLOCK_AUTH_PROVIDERS_FILE=/etc/yardlock/auth/providers.yaml > deploy/local/.state/auth.env
bash -c '. deploy/local/lib.sh && dc up -d gateway'
```

### Personal Gmail account (no Workspace)

Consent screen: user type **External**, publishing status **Testing**, and add your Gmail address under **Test
users** (only listed test users can consent while Testing). Scopes: `openid`, `email`, `profile` only. Then:

```sh
CLIENT_ID=1234567890-abc123.apps.googleusercontent.com   # from the console, section 1
MY_GMAIL=you@gmail.com
read -rs -p 'Client secret: ' CLIENT_SECRET; echo
mkdir -p deploy/local/.state/auth
printf '%s' "$CLIENT_SECRET" > deploy/local/.state/auth/google-client-secret
cat > deploy/local/.state/auth/providers.yaml <<EOF
providers:
  - id: google
    name: Google
    kind: google
    client_id: $CLIENT_ID
    client_secret_file: /etc/yardlock/auth/google-client-secret
    allow_any_account: true
    allowed_emails: [$MY_GMAIL]
EOF
chmod 0644 deploy/local/.state/auth/*
echo YARDLOCK_AUTH_PROVIDERS_FILE=/etc/yardlock/auth/providers.yaml > deploy/local/.state/auth.env
bash -c '. deploy/local/lib.sh && dc up -d gateway'
```

`allowed_emails` keeps anyone else out even if they reach the consent screen; drop it later to let others sign in
and wait for access. Your first Google sign-in shows "Signed in as you@gmail.com. An administrator must grant
access": sign in as eve (dev IdP, admin), grant yourself a group under *Waiting for access* (or pre-assign your Gmail
address before signing in), then sign in with Google again.

Sign in as eve (dev IdP, admin) at `https://yardlock.blackwebwolf.pl:8443` and open *Users & groups* to pre-assign a
group to your Google email (or grant it from *Waiting for access* after a first attempt), then sign in with Google in
another browser profile. The dev users' `@yardlock.localhost` emails are identities only and do not interfere:
assignments are per provider. `deploy/local/.state` is never committed.

## Troubleshooting

| Login page says | Cause (gateway log `oidc login failed` has the detail) |
| --- | --- |
| This account is not allowed | `hd` missing (consumer account) or not in `allowed_hosted_domains`; or the email is not in `allowed_emails` |
| Email address not verified | `email_verified` false |
| No access yet (Signed in as ...) | no group from any source and `require_group`; the attempt waits under *Waiting for access* |
| Too many sign-in attempts | more than 20 callbacks per minute from one client IP (check `trustedProxies` behind a proxy) |
| Sign-in provider unavailable | token endpoint unreachable, or Workspace API / directory error |
| Sign-in did not complete | anything else: state/PKCE/nonce mismatch, wrong client secret, no refresh token |
| Your session ended | idle/absolute timeout, logout elsewhere, revoked, or a re-check refused the user |
| (Google's page) Error 401: invalid_client | wrong or deleted `client_id`, or the client was created less than about 5 minutes ago |

`redirect_uri_mismatch` on Google's page means the URI in the client does not equal `YARDLOCK_PUBLIC_URL/auth/callback` (with the port, unless it is 443).
