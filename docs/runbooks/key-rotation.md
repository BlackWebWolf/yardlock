# Key rotation

## Session keys

Variables: `YARDLOCK_SESSION_KEY` (signs new sessions) and `YARDLOCK_SESSION_KEYS_PREVIOUS` (comma-separated; still verified). Each is base64 of at least 32 random bytes (`openssl rand -base64 32`). `YARDLOCK_SESSION_KEYS_PREVIOUS` without `YARDLOCK_SESSION_KEY` is a startup error. Sessions last `YARDLOCK_SESSION_TTL` (default 8h, max 24h).

1. Generate the new key.
2. Set `YARDLOCK_SESSION_KEY=<new>` and `YARDLOCK_SESSION_KEYS_PREVIOUS=<old>` (append older keys if several are live). Roll the gateway.
3. After one `YARDLOCK_SESSION_TTL` remove the old key from `..._PREVIOUS` and roll again.

To force everyone to log in again (suspected leak), do not keep the old key as previous.

Chart gap: the gateway template injects `secrets.sessionKeys` as `YARDLOCK_SESSION_KEYS`, which `internal/config` does not read. Until the chart is fixed, pass the real variables through `config.extraEnv`.

## Scan signing key

Each scan worker signs verdicts with an Ed25519 key (ADR 0006). The chart mounts it as a file from `secrets.scanSigningKey` and sets `YARDLOCK_SCAN_KEY_FILE` on the worker. The gateway trusts public keys by `key_id = ed25519:` + hex(SHA-256(pub)[:8]). An unsigned, badly signed, or unknown-key verdict counts as `error` and goes to review.

Rotation: add the new public key to the gateway's trusted set, deploy workers with the new private key, then remove the old public key once nothing you need still depends on it (old rows stay verifiable while their key is listed). Planned: the worker command and the gateway's trusted-key setting are not in `internal/config` yet, so no variable is named here.

## CI JWT namespaces

`YARDLOCK_CI_JWT_NAMESPACES` is a comma-separated allowlist of GitLab group or project paths. A pipeline is accepted if its `project_path` equals an entry or sits below it. It is required whenever `YARDLOCK_CI_JWT_ISSUER` is set, and the issuer requires `YARDLOCK_CI_JWT_AUDIENCE`.

- Add a namespace: append it and roll the gateway.
- Remove one: delete it and roll. The allowlist is checked on every token verification.
- Change the audience (for example after a token leak): change `YARDLOCK_CI_JWT_AUDIENCE` and `aud` under `id_tokens` in every pipeline in the same change; there is no overlap window.
- The chart exposes `config.ciJwt.issuer` and `config.ciJwt.audience` but not namespaces. Add `YARDLOCK_CI_JWT_NAMESPACES` via `config.extraEnv`.

## API tokens

Prefix `ylk_`; only the SHA-256 is stored. Rotate by creating a new token, switching clients, then deleting the old one. Planned: token management endpoints and the DB-backed store.
