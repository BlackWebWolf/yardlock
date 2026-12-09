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
  over HTTPS, so every plugin entry must have an object source.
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
  whatever registry the user's npm config names.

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
   serves git.
4. Org lockdown is shipped as a generated managed-settings drop-in
   (`GET /{feed}/claude-plugin/managed-settings.json`) for MDM or config management to install:
   `strictKnownMarketplaces` = only the Yardlock marketplace URL, `extraKnownMarketplaces` with
   `autoUpdate: true`, `strictPluginOnlyCustomization` covering agents, hooks and mcp (skills: see Decided),
   `disableSideloadFlags`, `disableCommandPluginSources`, claude.ai plugin sync off, and
   `enabledPlugins: false` for every revoked or expired plugin.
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
   point at Yardlock (otherwise Claude Code installs from the public registry). Python dependencies
   cannot be gated until a PyPI format exists (S6); until then runtime `pip`/`uv` use is flagged
   and blocks auto-approval.

## Consequences
- Users keep the normal `/plugin` flow; only the marketplace source changes.
- Revocation reaches laptops through two paths: the marketplace stops listing the version (no new
  installs or updates) and the managed-settings drop-in blocks it (`enabledPlugins: false`). The
  second needs the MDM/config pull to run, so incident revocation latency equals that interval.
- Per-plugin allowlisting is Yardlock's job, since Claude Code only allowlists marketplaces.
- Loose skills in `~/.claude/skills` are only blocked if `strictPluginOnlyCustomization` covers
  them; S0 confirms this on a real install before we promise it.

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

## Open questions
- Authentication: the docs do not say whether Claude Code can send credentials when fetching a
  `url` marketplace or an `archive`. Until confirmed, Yardlock's plugin routes are reachable only on
  the private network (Tailscale/WARP), with no token in URLs.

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
