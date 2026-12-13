# Notifications: Slack and webhooks

Yardlock posts events to Slack channels (incoming webhooks) and to signed HTTP webhooks. Delivery runs in the jobs
worker through the queue: a receiver that is down is retried, and a slow one never holds up a request.

## How a request shows up

```
filed ──► fetched and checked ──┬─► policy decides ──────────────────┐
                                └─► needs a person ─► person decides ─┴─► request completed
```

| Moment | Event | Who wants it |
|---|---|---|
| A request is filed | `request.created` | rarely anyone: most requests are decided by the policy minutes later |
| Checks ran and the policy cannot decide | `request.needs_review` | approvers: this is the one that asks for action |
| A break-glass request is filed | `request.break_glass` | approvers, security |
| One item is approved, rejected or promoted | `request.decided` | integrations that act per version; too detailed for a channel |
| No item is pending any more, however the last one was settled (decision, policy, refusal, promotion) | `request.completed` | the team: one message per request, every item with who decided it and why |
| A version could not be fetched safely (signature, digest) | `version.fetch_rejected` | security (critical) |
| An item was refused because its version was revoked | `request.item_refused` | the team |

`request.completed` answers "was it reviewed, and what came out": its title says approved, rejected or partly
approved, and it lists each item, for example:

```
✅ npm:lodash@4.17.21 approved by policy: policy auto-approve: checked: integrity=pass, osv=pass
⛔ npm:left-pad@1.3.0 rejected by carol@example.com: install script runs curl | sh
```

"policy" means the policy decided on its own, "pipeline" means the version was refused before review (for example a
publisher checksum mismatch), anything else is the person who decided. Every message has a button to the request.

Other events:

| Event | Severity | Meaning |
|---|---|---|
| `blob.digest_mismatch` | critical | upstream bytes changed for a pinned version ([runbook](runbooks/digest-mismatch.md)) |
| `signing_key.changed` | critical | an upstream's signing key changed |
| `version.revoked` | info | an approval was revoked |
| `version.expiring` | info | an approval expires soon |
| `approval.expired` | info | an approval has expired |
| `scan.failed` | warning | a scanner errored on a version |
| `version.vulnerable` | warning, critical for a critical finding | a re-scan found new findings on an approved version above the feed's `monitor.notify_at`, or one that `monitor.revoke_at` revokes (now, after `revoke_after`, or "would revoke" in a shadow feed); `details` carry `action`, `findings`, `approver_groups`, `revoke_due_at` and `used_by` ([product.md](product.md#approved-then-vulnerable)) |

Critical events go to every sink, whatever its `events` list says.

## Recommended setup

Three destinations cover most teams:

| Destination | Events |
|---|---|
| `#yardlock-approvals` (approvers) | `request.needs_review`, `request.break_glass` |
| `#dev` or a team channel | `request.completed`, `request.item_refused`, `version.revoked`, `version.expiring` |
| `#security` | the critical events (automatic), `scan.failed` |

`sinks.json`:

```json
[
  {"name": "approvals", "type": "slack", "url": "https://hooks.slack.com/services/T000/B000/XXXX",
   "events": ["request.needs_review", "request.break_glass"]},
  {"name": "team", "type": "slack", "url": "https://hooks.slack.com/services/T000/B001/YYYY",
   "events": ["request.completed", "request.item_refused", "version.revoked", "version.expiring"]},
  {"name": "security", "type": "slack", "url": "https://hooks.slack.com/services/T000/B002/ZZZZ",
   "events": ["scan.failed"]}
]
```

| Field | Meaning |
|---|---|
| `name` | unique; shown in logs and job metadata |
| `type` | `slack` (incoming webhook) or `webhook` (signed JSON) |
| `url` | the incoming-webhook URL, or your endpoint |
| `secret` | `webhook` only, required: the HMAC key |
| `events` | event kinds to send; empty sends everything |

The file holds the webhook URLs, which are credentials: keep it in a secret, not in the repository. Set
`YARDLOCK_NOTIFY_SINKS_FILE` on the gateway and the jobs worker; with the Helm chart, put the file under the key
`sinks.json` in the Secret named by `secrets.notifySinks`. If the cluster restricts egress, allow the receivers
in `networkPolicy.notifyCIDRs`.

**Slack side.** Create a Slack app (or use an existing one), turn on *Incoming Webhooks*, and add one webhook per
channel. Nothing else is needed: Yardlock only posts.

## Webhooks

A `webhook` sink receives each event as JSON (`schema: yardlock.event.v1`), with:

- `X-Yardlock-Timestamp`: Unix seconds,
- `X-Yardlock-Signature`: `sha256=<hex>`, the HMAC-SHA256 of `<timestamp>.<body>` keyed by the sink's `secret`.

Check the signature with a constant-time compare and reject timestamps more than five minutes away, so a captured
request cannot be replayed. Go receivers can call `notify.VerifySignature`. Answer 2xx quickly; a 4xx other than
408 and 429 stops the retries, anything else is retried. `id` identifies the event: deduplicate on it.

Fields: `kind`, `severity`, `occurred_at`, `title`, `url`, and when they apply `package`, `version`, `feeds`,
`requester`, `decider`, `decision`, `reason`, `request_id`, `version_id`, `expires_at`, `details`, and for
`request.completed` an `items` list (`package`, `version`, `status`, `decided_by`, `reason`).

## Limits

- One Slack message per event: a request's messages are not threaded together. Route `request.completed` rather
  than `request.created` + `request.decided` to keep a channel readable.
- Nothing is sent to the requester personally; incoming webhooks post to channels.
- Approving happens in the web UI, never from Slack, so four-eyes and the audit trail rest on the sign-in identity.
- `request.completed` is sent once per request; in a rare race (a refusal and a person's decision settling the
  last items at the same moment) it can be sent twice, with the same `id`.
