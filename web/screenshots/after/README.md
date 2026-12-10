# UI redesign: screenshots

Every page in light and dark at 1440×900, against the MSW mock world (`MOCK_NOW` 2026-12-08 12:00 UTC).
Regenerate with `npm run build:mock`, `npx vite preview --mode mock --outDir dist-mock --port 4199`, then
`node scripts/screenshots.mjs screenshots/after http://localhost:4199` (`ONLY=login,users` for a subset).

| Page | Light | Dark |
|---|---|---|
| Sign in | ![](login-light.png) | ![](login-dark.png) |
| Sign in, refused (`login_error=no_groups`) | ![](login-error-light.png) | ![](login-error-dark.png) |
| Sign in after the session ended | ![](login-session-expired-light.png) | ![](login-session-expired-dark.png) |
| Packages (search) | ![](packages-light.png) | ![](packages-dark.png) |
| Package: terraform `hashicorp/aws` | ![](package-detail-light.png) | ![](package-detail-dark.png) |
| Package: OCI `docker.io/library/ruby` (tags, platforms, feed track, row actions) | ![](package-detail-oci-light.png) | ![](package-detail-oci-dark.png) |
| Scan drawer (findings by severity, signature, scanner error) | ![](package-scan-drawer-light.png) | ![](package-scan-drawer-dark.png) |
| Requests | ![](requests-light.png) | ![](requests-dark.png) |
| Request form opened from a blocked client's link (preflight: already requested) | ![](request-new-from-client-link-light.png) | ![](request-new-from-client-link-dark.png) |
| Request form preflight, revoked: error card, submit disabled | ![](request-preflight-revoked-light.png) | ![](request-preflight-revoked-dark.png) |
| Request form preflight, already approved: pull command, no request needed | ![](request-preflight-approved-light.png) | ![](request-preflight-approved-dark.png) |
| Request form preflight, rejected before: re-request | ![](request-preflight-rejected-light.png) | ![](request-preflight-rejected-dark.png) |
| Request form preflight, approval expired: re-request | ![](request-preflight-expired-light.png) | ![](request-preflight-expired-dark.png) |
| Request form preflight, not known yet: fetched and scanned on submit | ![](request-preflight-unknown-light.png) | ![](request-preflight-unknown-dark.png) |
| Request form preflight, known, not approved in the feed yet | ![](request-preflight-requestable-light.png) | ![](request-preflight-requestable-dark.png) |
| Request detail (items, evidence, activity) | ![](request-detail-light.png) | ![](request-detail-dark.png) |
| Request detail, break-glass | ![](request-detail-break-glass-light.png) | ![](request-detail-break-glass-dark.png) |
| Request detail, rejected: red outcome, neutral signature with short key id | ![](request-detail-rejected-light.png) | ![](request-detail-rejected-dark.png) |
| Request detail, partly approved: amber "1 of 3" | ![](request-detail-partly-approved-light.png) | ![](request-detail-partly-approved-dark.png) |
| Request detail, approved: the only green request outcome | ![](request-detail-approved-light.png) | ![](request-detail-approved-dark.png) |
| Approvals queue | ![](approvals-light.png) | ![](approvals-dark.png) |
| Decision dialog | ![](approvals-decision-dialog-light.png) | ![](approvals-decision-dialog-dark.png) |
| Keyboard shortcuts (`?`) | ![](shortcut-sheet-light.png) | ![](shortcut-sheet-dark.png) |
| Dashboards | ![](dashboards-light.png) | ![](dashboards-dark.png) |
| Audit (as the incident revoker) | ![](audit-light.png) | ![](audit-dark.png) |
| Account | ![](account-light.png) | ![](account-dark.png) |
| Not found | ![](not-found-light.png) | ![](not-found-dark.png) |
| Users & groups (admin; sources idp / static / assigned, audit trail) | ![](users-groups-light.png) | ![](users-groups-dark.png) |
| Change groups: checklist of every assignable group with what it grants, static group locked, one reason | ![](users-groups-edit-dialog-light.png) | ![](users-groups-edit-dialog-dark.png) |
| Granting admin asks for confirmation | ![](users-groups-admin-confirm-light.png) | ![](users-groups-admin-confirm-dark.png) |
| Grant access from *Waiting for access* (at least one group) | ![](users-groups-grant-dialog-light.png) | ![](users-groups-grant-dialog-dark.png) |
