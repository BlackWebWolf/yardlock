# Web UI design note

The web UI is a calm tool surface: a sidebar (Requests, Approvals with a live count, Packages, Dashboards,
Audit, Account, and Users & groups for admins), a top bar with the promotion path of feeds (feeds you approve are highlighted), theme toggle,
shortcut sheet and user menu. Screens are in `web/screenshots/after/`.

## Tokens and components

- `web/src/styles/tokens.css` holds every colour, size and radius as CSS custom properties. Light and dark come
  from one definition through `light-dark()`; `color-scheme` follows the OS unless the toggle pins
  `data-theme="light|dark"` (stored in `localStorage`).
- One accent (indigo) plus semantic pairs (ok, warn, danger, info, neutral), each with ink, soft background and
  border. All text pairs meet WCAG 2.2 AA (4.5:1) in both themes. Status never relies on colour alone:
  `StatusChip` always renders an icon and a word (approved, pending, rejected, revoked, expired; pass, warn,
  fail, error). Which tone a word gets follows the colour rule below.
- System font stack, no web font, no external requests. Icons are inline SVG paths (`components/ui/Icon.tsx`).
- Reusable pieces in `web/src/components/ui/`: Button, StatusChip/Chip, Card, PageHeader, Tabs (ARIA tablist with
  roving focus), Toast (focusable live region), EmptyState (always says what to do next), Skeleton, ErrorState
  (shows the API `request_id`), KeyHint, Charts (inline SVG bars and daily columns, single hue, direct labels;
  the table under each chart is the data view). Dialogs and the scan drawer share `Modal` (focus trap, Escape,
  focus return).
- No new runtime dependency and no CSS-in-JS. No inline scripts; the theme is applied in `main.tsx` before the
  first render. The server CSP (`frame-ancestors 'none'`) is unchanged.

## Colour rule

Colour says what a status means for the requester, not where it is in its lifecycle.

- **Green (ok)** only for outcomes that are usable and good: approved and still in force (served), a policy
  auto-approve, a scan pass by every required scanner. Nothing else is green.
- **Red (danger)** for rejected, revoked, scan fail or error, invalid or missing signatures.
- **Amber (warn)** for whatever needs review or attention: needs review, pending, hold, scan warn, partly approved,
  expired or lapsed approvals, a pass with a required scanner missing or only the integrity check run.
- **Neutral (grey, no check icon)** for lifecycle facts that are not outcomes: open, scanning, decided, cancelled,
  requested, quarantined, already requested, seed, finished.
- **Integrity facts** ("Signed", "verified" e-mail, image-config dates) are neutral with an icon, never green, and say
  "verified" or "not verified"; invalid is red. Key ids show a short id (`ed25519:4796b7e1`) with the full id in
  the tooltip and a copy button, never cut-off text.

Request pages show the request's outcome (`outcome_summary` from the API: approved, partly approved "1 of 3",
rejected, revoked, approval lapsed, in review, scanning, cancelled), not the lifecycle `status` ("decided" says
nothing about approval); the lifecycle stays visible as "Stage" and is the Requests filter. An item approved
earlier whose version was revoked or expired since shows "version now revoked/expired", not green. The CLI prints
the same outcome.

Every status, verdict and outcome enum has an explicit tone in `web/src/lib/tones.ts` (typed per enum, so a new
value fails the typecheck) and `tones.test.ts` reads every enum in the generated `schema.d.ts` and fails on a value
without an expected tone; unknown words default to neutral, never green.

## Keyboard

`?` shortcut sheet, `/` package search, `g` then `r a p d u` to navigate. In the approval queue `j`/`k` move the
selection (the Review button takes focus), `a`/`r` open the decision dialog with approve/reject as the primary
action, `o` opens the request, and Ctrl+Enter in the reason box submits the chosen decision. Shortcuts never fire
while typing or while a dialog is open; "g then x" runs in the capture phase so page shortcuts on the same letter
do not see it.

## Behaviour and API changes

- Request form: reads `package` (falls back to `name`) and preselects `feed` from blocked-client links; per-format
  hints and placeholders for Package and Version.
- Request form preflight: once package, version(s) and feeds are known (debounced 300 ms), each version gets a card
  from `GET /packages/{format}/{name}/versions/resolve` (catalog only, never upstream). The card's tone is the
  server's answer: revoked = danger with who/when/why and submit disabled; approved = ok with the pull/install
  command; pending = neutral linking the open request; rejected/expired = warn, re-request allowed; unknown or
  requestable = neutral. While checking it is neutral ("Checking…"), never positive. The justification is focused
  from a client link only when the answer says a request is worth filing. The 409 `version_revoked` handling stays
  as the backstop (batch and lock-file modes have no preflight).
- An expired version keeps unrevoked feed rows, so the package page no longer shows them as approved ("approval
  not in force") and `actions.request_for` offers them again; a request item approved earlier shows "version now
  revoked/expired" when the version changed since.
- Package page: versions lead with the tag / `display_version`; the digest is secondary, truncated, mono and
  copyable; platforms are chips (platforms with empty os/arch, from indexes fetched before the field existed,
  show as "platform sha256:…"); `published_at_source: image_config` shows "image created" with a neutral
  "unverified" chip; each row shows its feeds as a promotion track; the scan chip opens a drawer from
  `GET /versions/{id}/scans` (findings sortable by severity, fixed version, links, signature, scanner error; "Load
  more findings" pages `GET /versions/{id}/scans/{scan}/findings`); row actions come from `actions.promote_to` /
  `actions.request_for` (promote via `POST /versions/{id}/promote`, request via `POST /requests` with the version,
  the digest for OCI) and open a dialog with a required reason. A 202 promotion is reported as "did not pass the
  policy, sent for review as request #N". All types come from the generated `api/schema.d.ts`.
- Scanner coverage (F11, not in the schema yet): `ScanStatus` reads optional `scanners_ran` / `scanners_required` on
  a verdict, scan summary or policy outcome. A pass where only `integrity` ran shows "integrity only — no
  vulnerability scan" and a pass with a required scanner missing shows "pass, incomplete" (both amber) instead of a
  green pass, missing required scanners are listed, and rule
  `scan.required-missing` gets a plain-language hint. Without those fields nothing changes.
- New Audit page reads `GET /audit/events` (filter tabs by action). The sidebar count calls
  `GET /approvals/queue` for approvers and refreshes after decisions; the top bar and package matrix call
  `GET /feeds`.
- Login page: product name and one-line description beside a sign-in card with one button per provider from
  `GET /auth/providers` ("Continue with <name>" for OIDC; Google's standard white "Sign in with Google" button with
  the multicolour G as a local SVG asset, so no remote load and no CSP change). `login_error` codes and
  `session_expired` (401 from `/me`) map to a plain-language alert; the code is removed from the URL. Both themes,
  tab order follows the buttons.
- Users & groups (admins only, `/admin/users`): search, users table (provider, effective groups, last seen,
  "not signed in yet" for pre-assignments), detail panel with each group's source chip (idp / static / assigned),
  "Change groups" opens a checklist of every assignable group with what it grants (IdP/static memberships checked
  and locked "from IdP"/"from static", the admin group in warning style with a confirmation step) and one required
  reason; the same dialog pre-assigns by email and grants access from *Waiting for access* (at least one group). The
  dialog body scrolls on short windows with the buttons pinned. Own memberships are read-only with a note; server
  refusals (`self_assignment`, `group_not_assignable`, `last_admin`) are explained.
- Status labels are humanised ("needs review"); request activity (opened, scans, decisions, comments) is one
  timeline; the package page lost the always-empty "Last pulled" column.

## Bundle (gzip)

Before: JS 98.1 kB, CSS 1.1 kB. After: JS 112.2 kB, CSS 6.5 kB. The JS growth is the new Audit page, scan drawer,
action dialogs and shortcut handling; the design system itself is CSS.
