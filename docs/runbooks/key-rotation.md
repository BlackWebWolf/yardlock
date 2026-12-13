# Key rotation

## Session keys

Variables: `YARDLOCK_SESSION_KEY` (signs new sessions) and `YARDLOCK_SESSION_KEYS_PREVIOUS` (comma-separated; still verified). Each is base64 of at least 32 random bytes (`openssl rand -base64 32`). `YARDLOCK_SESSION_KEYS_PREVIOUS` without `YARDLOCK_SESSION_KEY` is a startup error. Sessions last at most `YARDLOCK_SESSION_TTL` (default 12h, max 24h) and end after `YARDLOCK_SESSION_IDLE_TIMEOUT` (default 1h) without requests. The cookie is an opaque id signed with the key; stored IdP refresh tokens are sealed under it too.

1. Generate the new key.
2. Set `YARDLOCK_SESSION_KEY=<new>` and `YARDLOCK_SESSION_KEYS_PREVIOUS=<old>` (append older keys if several are live). Roll the gateway.
3. After one `YARDLOCK_SESSION_TTL` remove the old key from `..._PREVIOUS` and roll again.

To force everyone to log in again (suspected leak), do not keep the old key as previous; the stored sessions then become unreadable. To end one person's sessions without a key change use `POST /api/v1/admin/sessions/revoke` (`YARDLOCK_ADMIN_GROUPS`) or `DELETE FROM sessions WHERE subject = ...` as the schema owner.

The chart reads `secrets.sessionKey` into `YARDLOCK_SESSION_KEY` and `secrets.sessionKeysPrevious` into `YARDLOCK_SESSION_KEYS_PREVIOUS`; every secret variable also accepts a `<NAME>_FILE` form naming a mounted file.

## Scan signing key

Each scan worker signs verdicts with an Ed25519 key (ADR 0006). The chart passes it from `secrets.scanSigningKey` as the env var `YARDLOCK_SCAN_KEY` on the scan worker only; it is not mounted as a file, so the checks the worker runs cannot read it ([security review 2026-12](../security/review-2026-12.md)). Rotating it means updating the Secret and restarting the worker pods. The gateway trusts public keys by `key_id = ed25519:` + hex(SHA-256(pub)[:8]). An unsigned, badly signed, or unknown-key verdict counts as `error` and goes to review.

Rotation: add the new public key (hex) to `YARDLOCK_SCAN_TRUSTED_KEYS` on the gateway (chart: `config.scan.trustedKeys`), deploy workers (`yardlock worker --role=scan`) with the new private key, then remove the old public key once nothing you need still depends on it (old rows stay verifiable while their key is listed).

## Audit anchor key

The audit-anchor CronJob signs chain heads with an Ed25519 seed from `secrets.auditAnchorKey` (`YARDLOCK_AUDIT_ANCHOR_KEY_FILE`, ADR 0005 addendum). Verification trusts the public keys in `YARDLOCK_AUDIT_ANCHOR_TRUSTED_KEYS` (chart: `config.auditAnchor.trustedKeys`), and every stored anchor must verify, so never drop a retired key while anchors signed by it exist.

Rotation: append the new public key to the trusted list, replace the Secret's seed, and let the next run sign with it. After a suspected key theft, rotate at once and record the time: anchors signed by the stolen key after that time are not evidence; earlier ones still are (Object Lock).

## Database role passwords

Each role DSN Secret (`secrets.databaseDsn`, `jobsDatabaseDsn`, `scanDatabaseDsn`, `auditDatabaseDsn`) carries the role's password; with `config.database.setPasswords` the migrate hook sets it. Rotate by updating the Secret, running `helm upgrade` (the hook sets the new password) and then `kubectl rollout restart` on the gateway, jobs and worker Deployments: env from a Secret is read at pod start, and pods with the old password cannot open new connections. Rotate the owner password (`secrets.migrateDatabaseDsn`) with your DBA tooling.

## CI JWT namespaces

`YARDLOCK_CI_JWT_NAMESPACES` is a comma-separated allowlist of GitLab group or project paths. A pipeline is accepted if its `project_path` equals an entry or sits below it. It is required whenever `YARDLOCK_CI_JWT_ISSUER` is set, and the issuer requires `YARDLOCK_CI_JWT_AUDIENCE`.

- Add a namespace: append it and roll the gateway.
- Remove one: delete it and roll. The allowlist is checked on every token verification.
- Change the audience (for example after a token leak): change `YARDLOCK_CI_JWT_AUDIENCE` and `aud` under `id_tokens` in every pipeline in the same change; there is no overlap window.
- The chart sets namespaces from `config.ciJwt.namespaces` (required with an issuer).
- `YARDLOCK_CI_JWT_GROUPS` (chart `config.ciJwt.groups`) are granted to every pipeline. A pipeline may promote into (or file `seed`/`break_glass` requests for) the feeds in `YARDLOCK_REQUIRE_PROTECTED_REF_FEEDS` (default `staging,prod`, `none` = no feed; chart `config.requireProtectedRefFeeds`) only when its job JWT carries `ref_protected: "true"`; other tokens get 403 `protected_ref_required`. GitHub Actions OIDC tokens (`YARDLOCK_GITHUB_OIDC_*`, chart `config.githubOidc`) have no such claim: they are protected only through `YARDLOCK_GITHUB_OIDC_PROTECTED_REFS` or `YARDLOCK_GITHUB_OIDC_PROTECTED_ENVIRONMENTS`.

## API tokens

People create and revoke their own tokens in the UI (user menu → **API tokens**, see [getting a token](../cli.md#getting-a-token)); rotate one by creating a new token, switching clients, then revoking the old one. The rest of this section is about the static tokens file, for service accounts.

Prefix `ylk_`; only the SHA-256 is stored. Rotate by creating a new token, switching clients, then deleting the old one. Tokens are listed as `{"sha256", "subject", "display", "groups", "expires_at"}` entries in `YARDLOCK_API_TOKENS_FILE` and loaded at start; roll the gateway after editing. `expires_at` (RFC 3339) is optional; set it on every token, and keep approver-group tokens short-lived: a token is a bearer credential without the CSRF and sign-in protections of a browser session. An expired token stops authenticating at once, without a restart. Give a person's token that person's subject (e.g. `oidc:<sub>`, as the local stack does) so the self-approval check sees one identity; a person is better served by a personal token, which follows their groups.
