# Google sign-in, providers and group assignments

Yardlock can offer several sign-in providers on the login page. The `YARDLOCK_OIDC_*` variables stay provider
`default`; more providers come from `YARDLOCK_AUTH_PROVIDERS_FILE` (chart `config.authProviders`). This runbook sets up
**Sign in with Google** for a Google Workspace organisation and explains where users' groups come from.

## How it behaves

- Only Workspace accounts of `allowed_hosted_domains` get in: the ID token's `hd` claim must be one of them and
  `email_verified` must be true. The `hd` request parameter is only an account-chooser hint. Consumer accounts
  (gmail.com) have no `hd` and are refused. A google provider without `allowed_hosted_domains` refuses to load.
- Google tokens carry no groups. A user's groups are the union of:
  - **assigned**: given by an admin on the *Users & groups* page (or the `/api/v1/admin/users` API), keyed on
    provider + verified email, also before the first sign-in. The default source for Google.
  - **static** (optional seed): `groups.static_file`, a YAML mapping of emails and domains to groups.
  - **idp** (optional): `groups.google_workspace`, Google groups read through the Cloud Identity API.
- `require_group` (default `true` for google): a user with no group at all is refused with "No access yet".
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
3. Copy the client id (`….apps.googleusercontent.com`) and the client secret. Store the secret in your secret manager;
   it never goes into values files or Git.

An Internal consent screen limits who can consent; Yardlock still checks `hd` itself, so a misconfigured (External)
consent screen does not open the door.

## 2. Configure Yardlock

Providers file (chart: `config.authProviders`, rendered to `/etc/yardlock/auth/providers.yaml`):

```yaml
providers:
  - id: google                      # [a-z][a-z0-9-]*, appears in subjects and audit events; do not rename later
    name: Google                    # button label is always "Sign in with Google" for kind google
    kind: google
    client_id: 1234567890-abc.apps.googleusercontent.com
    client_secret_file: /var/run/yardlock/auth/google-client-secret
    allowed_hosted_domains: [example.com]
    # require_group: true           # default for google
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
  adminGroups: [platform-admins]    # who may assign groups (never assignable themselves)
  authProviders: [ ...as above... ]
  staticGroups: {}                  # optional seed: {users: {alice@example.com: [prod-approvers]}, domains: {example.com: [developers]}}
secrets:
  authProviders: {name: yardlock-auth}  # Secret with key google-client-secret (and google-workspace.json)
```

Create the Secret out of band, e.g. `kubectl create secret generic yardlock-auth --from-file=google-client-secret=…`.
The gateway needs egress to `accounts.google.com`, `oauth2.googleapis.com`, `www.googleapis.com` (JWKS) and, with
Workspace groups, `cloudidentity.googleapis.com`. Restart the gateway after changing the providers file; the static
groups file is re-read on change.

Assignable groups are the names the configuration uses: feed `approver_groups` (including `ai-tooling` style plugin
approvers), `revokerGroups`, `ciJwt.groups` and `auditGroups`. `adminGroups` can only come from the IdP or config.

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
  "unverified app" warning. Google expires refresh tokens of Testing external apps after 7 days, except for apps
  requesting only `openid`, `email` and `profile`, which is all Yardlock asks for, so the 5-minute re-check keeps
  working. Add any other scope and users are logged out after a week. Yardlock also requires an `hd` claim, so test
  users must be Workspace accounts; gmail.com accounts are refused whatever the consent screen says.

The dev IdP stays the default provider; the Google button appears only when a provider file is present.

```sh
mkdir -p deploy/local/.state/auth
printf '%s' '<client secret>' > deploy/local/.state/auth/google-client-secret
cat > deploy/local/.state/auth/providers.yaml <<'EOF'
providers:
  - id: google
    name: Google
    kind: google
    client_id: <client id>
    client_secret_file: /etc/yardlock/auth/google-client-secret
    allowed_hosted_domains: [<your domain>]
EOF
chmod 0644 deploy/local/.state/auth/*   # the gateway runs as uid 65532
echo YARDLOCK_AUTH_PROVIDERS_FILE=/etc/yardlock/auth/providers.yaml > deploy/local/.state/auth.env
bash -c '. deploy/local/lib.sh && dc up -d gateway'
```

Sign in as eve (dev IdP, admin) at `https://yardlock.blackwebwolf.pl:8443` and open *Users & groups* to pre-assign a
group to your Google email, then sign in with Google in another browser profile. Without an assignment you see "No
access yet". The dev users' `@yardlock.localhost` emails are identities only and do not interfere: assigned groups
are keyed on provider + email. `deploy/local/.state` is never committed.

## Troubleshooting

| Login page says | Cause (gateway log `oidc login failed` has the detail) |
| --- | --- |
| This account is not allowed | `hd` missing (consumer account) or not in `allowed_hosted_domains` |
| Email address not verified | `email_verified` false |
| No access yet | no group from any source and `require_group` |
| Sign-in provider unavailable | token endpoint unreachable, or Workspace API / directory error |
| Sign-in did not complete | anything else: state/PKCE/nonce mismatch, wrong client secret, no refresh token |
| Your session ended | idle/absolute timeout, logout elsewhere, revoked, or a re-check refused the user |

`redirect_uri_mismatch` on Google's page means the URI in the client does not equal `YARDLOCK_PUBLIC_URL/auth/callback` (with the port, unless it is 443).
