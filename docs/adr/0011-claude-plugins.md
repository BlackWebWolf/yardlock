# ADR 0011: Claude Code plugins and skills as a package format

Status: proposed (2026-12-09)

## Context
Claude Code skills, and the plugins that carry them, are code an agent runs with the user's
permissions: SKILL.md instructions, scripts, hooks, MCP servers, LSP servers, monitors and `bin/`
executables. Today they come straight from git repos, URLs or npm, with no review, so they are the
same supply-chain risk Yardlock exists for (a changed upstream reaches every laptop on next update).

What Claude Code offers (docs read 2026-12-09; key names to be confirmed on a real install, task S0):
- Plugins come from a marketplace (`.claude-plugin/marketplace.json`). A plugin entry's `source` can
  be a relative path, `github`/`url`/`git-subdir` (git, pinnable by full commit `sha`), `npm`
  (package + version + registry), `archive` (`url` + `sha256`, https zip, digest enforced by Claude
  Code) or `command`. A marketplace can itself be a `url` source: only `marketplace.json` is fetched
  over HTTPS, so every plugin entry must have an object source. [S0: a `url` marketplace is also
  accepted over plain http unless `strictKnownMarketplaces` names only https; `archive` URLs must be
  https and must not be a loopback, link-local or cloud-metadata host.]
- Standalone skills live in `~/.claude/skills`, project `.claude/skills`, `--add-dir` dirs, a managed
  directory, or are synced from claude.ai. There is no install command for them.
- Managed settings (file, `managed-settings.d/` drop-ins, or MDM) can restrict sources:
  `strictKnownMarketplaces` (allowlist of marketplace sources; `[]` blocks all), `blockedMarketplaces`,
  `extraKnownMarketplaces` (with locked `autoUpdate`), `enabledPlugins` (`true` force-enables,
  `false` blocks), `strictPluginOnlyCustomization` (block skills/agents/hooks/mcp from user and
  project sources), `disableSideloadFlags`, `disableCommandPluginSources`, `syncClaudeAiPlugins`.
- Gaps: the allowlist is per marketplace source, not per plugin; there is no signature or content
  hash check for git sources; there is no documented lockfile; installed plugins are re-checked
  against the source allowlist at session start, not against a version list. On install or update,
  a plugin with `package.json` + lockfile gets `npm`/`bun install` with scripts disabled, from
  whatever registry the user's npm config names. [S0: confirmed; `npm ci --ignore-scripts` honours
  `~/.npmrc` and `npm_config_registry`, and the plugin is installed even when that install fails.]

## Decision
1. New format `claude-plugin`. Upstream sources accepted at request time: git repo (+ optional
   subdir) pinned to a full commit SHA, `archive` URL + sha256, npm package + version. Branch or tag
   names are resolved to a SHA at request time and only the SHA is pinned. Standalone skills
   (a folder with SKILL.md) are wrapped into a one-skill plugin with a generated `plugin.json`.
2. Ingest builds a deterministic zip (sorted entries, fixed timestamps and modes, no symlinks
   leaving the tree, size and file-count limits) and stores it content-addressed (ADR 0002). The
   zip's sha256 is the version digest. Provenance records the upstream commit, signed-commit/tag
   verification result (GPG or gitsign) when present, and the archive or npm integrity.
3. Yardlock serves one marketplace per feed at `/{feed}/claude-plugin/.claude-plugin/marketplace.json`
   (ADR 0009 routing). It lists only versions approved in that feed, each as
   `{"source":"archive","url":"<yardlock>/{feed}/claude-plugin/<name>/<digest>.zip","sha256":"<digest>"}`
   with an explicit `version`. Claude Code then enforces the digest Yardlock pinned; Yardlock never
   serves git. [S0: the version string, not the digest, is the update signal, so a rebuilt zip
   needs a new `version`. The Yardlock hostname must not resolve to loopback or link-local.]
4. Org lockdown is shipped as a generated managed-settings drop-in
   (`GET /{feed}/claude-plugin/managed-settings.json`) for MDM or config management to install:
   `strictKnownMarketplaces` = only the Yardlock marketplace URL, `extraKnownMarketplaces` with
   `autoUpdate: true`, `strictPluginOnlyCustomization` covering agents, hooks and mcp (skills: see Decided),
   `disableSideloadFlags`, `disableCommandPluginSources`, claude.ai plugin sync off, and
   `enabledPlugins: false` for every revoked or expired plugin.
   [S0 changes: (a) `enabledPlugins` is keyed by plugin id, not version, so `false` disables every
   version of that plugin; a revoked *version* is handled by the marketplace (see Consequences)
   and `enabledPlugins: false` is kept for revoking a whole plugin. (b) Sync off is
   `syncClaudeAiPlugins: false`. (c) The URL in `strictKnownMarketplaces` and
   `extraKnownMarketplaces` must be identical to the one users add (match is exact after URL
   normalization; a query string does not match). (d) If the marketplace needs auth, the drop-in
   carries a `headersHelper` on the `extraKnownMarketplaces` source, not static `headers` (see
   Open questions).]
5. Scanning (ADR 0006 worker, new `plugin-inventory` scanner) produces evidence for the approver:
   every component (skills, commands, agents, hooks with their commands, MCP/LSP servers with
   command or URL, monitors, `bin/`), every executable or script file, outbound URLs and hosts,
   runtime fetches (`curl|sh`, `pip`/`uv` install, `npx`, `uvx`, `git clone`), credential paths
   (`~/.aws`, `~/.ssh`, `.env`, token variables), obfuscation (long base64, zero-width and
   look-alike characters), and instruction-injection markers in markdown (hidden HTML comments,
   "ignore previous instructions"-style text). Existing Trivy/OSV scanners cover bundled lockfiles.
6. Policy: a version with any hook, MCP/LSP server, monitor, `bin/` or script is never auto-approved
   (review in every feed). A markdown-only skill may auto-approve in sandbox after the release-age
   gate. An update is reviewed against a file-level diff with the last approved version.
7. Dependencies: a plugin with `package.json` is approved only if every locked dependency is
   approved in the npm feed of the same tier, and the lockdown docs require the org npm config to
   point at Yardlock (otherwise Claude Code installs from the public registry). [S0: confirmed
   (`~/.npmrc` and `npm_config_registry` are both honoured). A failed dependency install does not
   block the plugin, so the approval gate is the only control.] Python dependencies
   cannot be gated until a PyPI format exists (S6); until then runtime `pip`/`uv` use is flagged
   and blocks auto-approval.

## Consequences
- Users keep the normal `/plugin` flow; only the marketplace source changes.
- Revocation reaches laptops through two paths: the marketplace stops listing the version (no new
  installs or updates) and the managed-settings drop-in blocks it (`enabledPlugins: false`). The
  second needs the MDM/config pull to run, so incident revocation latency equals that interval.
  [S0 correction: when the marketplace drops the plugin *name*, installed copies fail to load
  ("not found in marketplace") once the client refreshes the marketplace, so this path is a real
  kill switch without MDM. When it only lists a *different version*, the installed old version keeps
  loading until the plugin is updated. So: revoking a version with an approved successor = list the
  successor (users get it on update); revoking a version with no successor = drop the plugin entry;
  urgent = also `enabledPlugins: false` via MDM. How fast an interactive client refreshes the
  marketplace (autoUpdate) is untested.]
- Per-plugin allowlisting is Yardlock's job, since Claude Code only allowlists marketplaces.
- Loose skills in `~/.claude/skills` are only blocked if `strictPluginOnlyCustomization` covers
  them; S0 confirms this on a real install before we promise it. [S0: confirmed, and `skills` in
  that key blocks user AND project skills together (see S0 results).]
- [S0] Plugin hooks run at session start before login, so an installed plugin's hook runs even in a
  session that never authenticates. Revocation has to stop the plugin loading; blocking the account
  is not enough.

## Decided (product owner, 2026-12-09)
- Plugins are approved by a new, dedicated approver group (`ai-tooling` by default, configurable
  per feed like other approver groups), not by the existing package approvers.
- Skills committed in company repositories (project `.claude/skills`) stay allowed: they are
  reviewed through normal code review. User-level skills (`~/.claude/skills`) and other
  non-Yardlock sources are blocked.
  Caveat for S0: the docs describe `strictPluginOnlyCustomization` as blocking user AND project
  sources together. If it cannot block only user-level skills, the fallback is to leave `skills`
  out of that key and detect user-level skills with a lightweight endpoint check instead (report,
  not block); S0 decides which.
  [S0 decision: the fallback. `strictPluginOnlyCustomization: ["skills"]` blocks user and project
  skills alike, and no managed key blocks only user-level skills. So the drop-in leaves `skills` out
  and user-level skills are detected, not blocked. `strictKnownMarketplaces` already stops a
  `~/.claude/skills/<name>/` folder that carries `.claude-plugin/plugin.json` from loading as a
  `<name>@skills-dir` plugin (its hooks do not run), so what stays allowed is markdown skills only.]

## Open questions
- Authentication: the docs do not say whether Claude Code can send credentials when fetching a
  `url` marketplace or an `archive`. Until confirmed, Yardlock's plugin routes are reachable only on
  the private network (Tailscale/WARP), with no token in URLs.
  [S0: answered. A `url` marketplace source takes `headers` or `headersHelper` (a command that
  prints a JSON header object), and same-origin archive downloads inherit them. A `headersHelper`
  declared in managed settings runs without a consent prompt. Static `headers` are copied in plain
  text into `~/.claude/plugins/known_marketplaces.json`. The helper's output is not stored. Still
  open: whether Yardlock issues per-user short-lived tokens for a helper, or stays network-only.]

## S0 results (Claude Code 2.1.337, 2026-12-09)
Run in a throwaway Linux container (npm package `@anthropic-ai/claude-code@2.1.337`, base image
pinned by digest), against a local HTTPS test server, without logging in. Session behaviour was
read from `claude -p --debug-file` (it loads settings, plugins, skills and SessionStart hooks before
it fails on the missing login). Raw logs: [0011-s0-evidence.md](0011-s0-evidence.md) (E1–E11).

| Question | Result | Evidence |
|---|---|---|
| `strictKnownMarketplaces` with a `url` source | Works: `[{"source":"url","url":"https://…/marketplace.json"}]`. The URL must match exactly after normalization (host case and `:443` ignored; a query string or another path is refused; http vs https differ). Refusal: `Marketplace source '<url>' (<host>) is blocked by enterprise policy. Allowed sources: <list>`. Local dirs refused too. Already-installed plugins from a marketplace no longer allowed fail to load (`Marketplace 'yl' is not in the allowed marketplace list`). The built-in Anthropic directory shows as blocked. | E4 |
| `blockedMarketplaces` | Works, exact match: `… is blocked by enterprise policy.` | E5 |
| `extraKnownMarketplaces` + `autoUpdate` | Shape `{"<name>":{"source":{…},"autoUpdate":true}}`. Registered at the next session start (`[reconcile] … (install)`, `Synced autoUpdate=true`), not by `claude plugin marketplace list/update`. Background auto-update of plugins not observed in `-p` runs (interactive untested). | E6, E9 |
| `enabledPlugins` in managed settings | `false` disables the plugin (hooks not registered, skills not loaded) even when user settings say `true`; `claude plugin enable` is refused. Keyed by plugin id, not version. Managed `true` + managed marketplace installs the plugin at session start with scope `managed`, and users cannot disable it. | E8 |
| `strictPluginOnlyCustomization` | `true` or an array of `skills`, `agents`, `hooks`, `mcp`. Blocks `~/.claude/<surface>` and project `.claude/<surface>`, settings.json hooks and `.mcp.json`. Plugin-provided and managed customizations are not blocked. | E10 |
| `disableSideloadFlags`, `disableCommandPluginSources` | Both work from a `managed-settings.d/` drop-in alone. `--plugin-dir` is refused at startup. A `command` source is refused before its command runs (without the flag it runs after `-y`). | E5 |
| `url` marketplace with `archive` sources; sha256 | Installs from `archive`. sha256 is enforced: the tampered zip was refused with `Plugin archive integrity check failed … expected sha256 …, got …`. | E1, E2 |
| Plain http | `url` marketplace over http: accepted (unless the strict list names https only). `archive` over http: refused (`Archive URLs must use https:// and must not point at a loopback, link-local, or cloud-metadata host`). | E3 |
| Credentials/headers on fetches | Yes. `headers` or `headersHelper` on the `url` marketplace source, inherited by same-origin archive downloads. Per-entry `headers`/`headersHelper` exist for archives (read from the schema, not exercised). Observed `Authorization` on all four requests. Static headers persist in plain text in `known_marketplaces.json`. Default requests carry no credentials (`User-Agent: Claude-Code-Plugin-Manager`). | E6 |
| Skills lock: user vs project | `["skills"]` blocks both user (`~/.claude/skills`) and project (`.claude/skills`) skills, through one flag. No managed key blocks user-level skills only (confidence: high; tested, plus the loader code in the binary). `strictKnownMarketplaces` alone stops `~/.claude/skills/<x>/.claude-plugin` "skills-dir" plugins from running hooks. | E10 |
| Revocation | Managed `enabledPlugins:false` disables at the next start. When the marketplace drops the plugin name, the installed copy fails to load after a marketplace refresh. When the marketplace lists only a newer version, the installed old version keeps loading until it is updated. | E8, E9 |
| Installed state; sha256 recorded? | `~/.claude/plugins/installed_plugins.json` (scope, installPath, version, timestamps), `cache/<mkt>/<plugin>/<version>/`, `known_marketplaces.json`, `marketplaces/<mkt>` (cached catalog). The sha256 is only in the cached catalog, not in the installed record. | E7 |
| What executes on install | For a plugin with a lockfile: `npm ci --ignore-scripts` (or `bun install --frozen-lockfile --ignore-scripts`). No lifecycle scripts ran. The registry comes from `~/.npmrc` / `npm_config_registry`, and lockfile URLs are rewritten to it. Install is fail-open: the plugin is installed even when the dependency install fails. Also: `command` sources (after consent) and `headersHelper`. Hooks first run at the next session start, before login. | E11 |

Design consequences, applied above and marked `[S0]`: revocation by version goes through the
marketplace, not `enabledPlugins`; skills are left out of `strictPluginOnlyCustomization`
(fallback = detect user-level skills); the authentication question is answered (`headersHelper`);
Decision 7 must not assume a failed dependency install blocks the plugin, so S5 should reject
plugins whose dependencies are not approved instead of relying on install failure.

Untested: interactive sessions (auto-update timing, `/plugin`, `/skills`), anything that needs a
Claude account (`syncClaudeAiPlugins`, claude.ai-synced skills, server-delivered managed settings),
a git marketplace for comparison (installing git in the container was refused by the tool sandbox),
macOS/Windows managed-settings delivery.

## Tasks
| ID | Task | Depends on |
|---|---|---|
| S0 | Confirm managed-settings keys and behaviour on a real Claude Code install (url marketplace, archive sha256 enforcement, strictPluginOnlyCustomization vs `~/.claude/skills`, revoked plugin with `enabledPlugins: false`, auth on url fetches); record results here | none |
| S1 | `claude-plugin` adapter: ingest from git SHA / archive / npm, deterministic zip, per-feed marketplace.json, archive serving, FilterMetadata, LogBlocked | S0 |
| S2 | `plugin-inventory` scanner with the evidence list above, golden tests on benign and hostile sample plugins | S1 |
| S3 | Policy rules (component-based review, markdown-only auto-approve in sandbox), UI evidence panel and file diff against last approved version | S2 |
| S4 | Managed-settings generator endpoint + revocation into `enabledPlugins`, docs for MDM rollout (macOS profile, Linux file, Windows registry) | S1 |
| S5 | npm dependency gating for plugins against the npm feed of the same tier | S1 |
| S6 | PyPI format (simple index + pinned wheels/sdists), separate track | none |
| S7 | e2e: real `claude` CLI in CI adds the Yardlock marketplace under strict managed settings, installs an approved plugin, is refused an unapproved one and a tampered archive | S1, S4 |
