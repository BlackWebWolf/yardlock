#!/usr/bin/env python3
"""Test IdP users for a test install (stdlib only; called by test-users.sh).

new DIR               writes users.json (password hashes), passwords, tokens.env, tokens.json, client-secret
devidp DIR URL        prints the dev IdP config.json for public URL (issuer URL/idp, redirect URL/auth/callback)
merge-tokens OLD NEW  prints the API token list OLD with the entries of NEW added (same subject replaced)

Same users and groups as deploy/local/users.json; never prints a secret.
"""
import base64
import hashlib
import json
import os
import secrets
import sys

USERS = [
    ("alice", "Alice (requester, seeder)", ["developers", "yardlock-seeders"]),
    ("bob", "Bob (sandbox + staging approver)", ["developers", "sandbox-approvers", "staging-approvers"]),
    ("carol", "Carol (prod approver)", ["prod-approvers"]),
    ("dana", "Dana (AI tooling, revoker)", ["ai-tooling", "revokers"]),
    ("eve", "Eve (admin)", ["admins", "auditors"]),
    ("frank", "Frank (no groups yet)", []),
    ("grace", "Grace (second staging + prod approver)", ["staging-approvers", "prod-approvers"]),
]
CLIENT_ID = "yardlock-test"


def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


def rand(n):
    return base64.urlsafe_b64encode(secrets.token_bytes(n)).decode().rstrip("=")


def write(d, name, body):
    fd = os.open(os.path.join(d, name), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(body)


def new(d):
    os.makedirs(d, mode=0o700, exist_ok=True)
    users, passwords, env, tokens = [], [], [], []
    for name, display, groups in USERS:
        pw, tok = rand(18), "ylk_" + rand(32)
        email = name + "@yardlock.test"
        users.append({"username": name, "name": display, "email": email, "groups": groups, "password_sha256": sha(pw)})
        passwords.append("%s %s\n" % (name, pw))
        env.append("%s_TOKEN=%s\n" % (name.upper(), tok))
        tokens.append({"sha256": sha(tok), "subject": "oidc:" + name, "display": email, "groups": groups})
    write(d, "users.json", json.dumps(users, indent=2))
    write(d, "passwords", "".join(passwords))
    write(d, "tokens.env", "".join(env))
    write(d, "tokens.json", json.dumps(tokens, indent=2))
    write(d, "client-secret", rand(32))


def devidp(d, url):
    url = url.rstrip("/")
    with open(os.path.join(d, "users.json")) as f:
        users = json.load(f)
    with open(os.path.join(d, "client-secret")) as f:
        secret = f.read().strip()
    print(json.dumps({
        "issuer": url + "/idp",
        "client_id": CLIENT_ID,
        "client_secret_sha256": sha(secret),
        "redirect_uris": [url + "/auth/callback"],
        "users": users,
        "password_hint": "kubectl -n yardlock get secret yardlock-test-users",
    }, indent=2))


def merge_tokens(old_path, new_path):
    with open(old_path) as f:
        text = f.read().strip()
    old = json.loads(text) if text else []
    with open(new_path) as f:
        new = json.load(f)
    subjects = {t["subject"] for t in new}
    print(json.dumps([t for t in old if t.get("subject") not in subjects] + new, indent=2))


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "new":
        new(sys.argv[2])
    elif len(sys.argv) == 4 and sys.argv[1] == "devidp":
        devidp(sys.argv[2], sys.argv[3])
    elif len(sys.argv) == 4 and sys.argv[1] == "merge-tokens":
        merge_tokens(sys.argv[2], sys.argv[3])
    else:
        sys.exit(__doc__)
