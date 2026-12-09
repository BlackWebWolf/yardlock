# Break-glass approval

Use only when a blocked version must ship now (production outage, security fix) and the normal request flow is too slow. There is no separate bypass in the code: break-glass is the normal approval path, used by an approver, with a mandatory written reason. A dedicated break-glass action (distinct audit action, forced short expiry, notification) is planned.

## Who can

- A member of the target feed's approver group (`feeds.approver_groups`; an empty list means nobody can approve, by design). Prod needs a prod approver.
- Not the requester: `POST /requests/{id}/decision` returns 403 `self_approval` for your own request. Ask a second approver, or have another person file the request.
- Promotion (`POST /versions/{id}/promote`) is allowed for approvers of the target feed when the version holds an active approval in the source feed (`promotes_from`: sandbox -> staging -> prod). It does not re-scan, but it re-checks the target feed's release-age gate and policy: if they do not auto-approve, the call returns 202 and files a pending request in the target feed for a second approver. A young emergency version therefore needs a direct approval of a request into the target feed (another approver decides), not a promotion. Promotion never extends the expiry cap of the request that approved the version.
- Pipelines can promote only into feeds without `require_protected_ref` unless their job runs on a protected ref (403 `protected_ref_required`).

## Procedure

1. Open the request (the 404 response carried `request_url`). Read the scan result and findings. A `fail` verdict rejects the version; do not override it without the security owner.
2. Record why: ticket id, impact, who asked. Put it in the decision/promotion `reason` and in a request comment (`POST /requests/{id}/comments`).
3. Approve with `POST /requests/{id}/decision`, or promote with `POST /versions/{id}/promote` and body `{"feed": "prod", "reason": "..."}`.
4. Confirm the audit entry: `GET /audit/export?from_seq=<n>` shows the decision and its actor (your OIDC subject). Every approval and promotion is hash-chained.
5. After the incident, have a second approver review the approval and run the normal scan on the version.

## Revert

`POST /versions/{id}/revoke` with `{"reason": "..."}` removes the version from every feed immediately. Approvers of every feed the version is active in may revoke, and so may members of the incident revoker groups (`YARDLOCK_REVOKER_GROUPS`, chart `config.revokerGroups`) in any feed; revokers cannot approve or promote. Revoked is terminal: the same version cannot be re-approved (ADR 0004), so approve a different version or digest if needed. Expiry also removes it (default 365 days prod/staging, 30 days sandbox).

## Verify the trail

`yardlock audit verify --anchors` (needs `YARDLOCK_DATABASE_DSN_AUDIT`, the blob store settings and `YARDLOCK_AUDIT_ANCHOR_TRUSTED_KEYS`; see [restore](restore.md)) must print `audit chain ok: ...`.

Status: the REST endpoints are served by `yardlock serve` under `/api/v1` (`yardlock approve` etc. in the CLI).
