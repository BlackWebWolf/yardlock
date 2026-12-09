# ADR 0011 S0 evidence: Claude Code plugin lockdown (2026-12-09)

Raw, trimmed logs behind the "S0 results" section of ADR 0011. No credentials were used: the
tokens below are dummy strings served by a local test server.

## Environment
- Throwaway container on colima (arm64), base image
  `node@sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb`
  (node:22-bookworm-slim), removed with its image at the end. Nothing from the host home was mounted.
- `npm install -g @anthropic-ai/claude-code@2.1.337` (dist-tags that day: stable 2.1.332,
  latest 2.1.337, next 2.1.340). `claude --version` -> `2.1.337 (Claude Code)`.
- Never logged in, no API key. Session-level behaviour was observed with
  `claude -p hi --debug-file <log>`: it prints `Not logged in · Please run /login` and exits 1, but
  settings, plugins, skills and SessionStart hooks are loaded first, so the debug log shows them.
- Local server (Python, port 443 with a throwaway CA trusted via `NODE_EXTRA_CA_CERTS`, and port 80)
  for `plugins.test` / `other.test` mapped to the container's eth0 IP in `/etc/hosts`; it logs
  every request's path and headers.
- Fixtures: marketplace `yl` at `https://plugins.test/mp/.claude-plugin/marketplace.json` with
  `archive` entries (+ `sha256`, `version`) for `benign` (one skill), `hooky` (SessionStart hook
  `touch /tmp/hooky-session-start-ran`), `tampered` (catalog sha256 = benign's digest, served bytes
  differ) and `deps` (`package.json` + `package-lock.json` for `is-number@7.0.0`, with
  pre/postinstall scripts that touch marker files). User skill `~/.claude/skills/x/SKILL.md`,
  project skill `~/proj/.claude/skills/y/SKILL.md` (cwd for all runs).
- Managed settings: `/etc/claude-code/managed-settings.json` and
  `/etc/claude-code/managed-settings.d/*.json`; both were read (E8 uses only a drop-in).

## E1. Baseline: url marketplace + archive install, request headers
```
$ claude plugin marketplace add https://plugins.test/mp/.claude-plugin/marketplace.json
✔ Successfully added marketplace: yl (declared in user settings)
$ claude plugin install benign@yl      -> ✔ Successfully installed plugin: benign@yl (scope: user)
$ claude plugin install hooky@yl       -> ✔ Successfully installed plugin: hooky@yl (scope: user)
server log:
GET /mp/.claude-plugin/marketplace.json  {"User-Agent": "Claude-Code-Plugin-Manager", "Accept": "application/json, text/plain, */*", ...}
GET /z/benign-1.0.0.zip                  {"User-Agent": "Claude-Code-Plugin-Manager", ...}   (no Authorization header)
```
A built-in `anthropic-plugin-directory` marketplace is always listed.

## E2. sha256 enforced
```
$ claude plugin install tampered@yl
✘ Failed to install plugin "tampered@yl": Plugin archive integrity check failed for
https://plugins.test/z/tampered-1.0.0.zip: expected sha256 e3511a6f…f396, got 05c30a4d…243c.
The archive was not installed. Verify the sha256 in the marketplace entry, or that the URL serves the intended file.
rc=1
```
Schema text shipped in the binary (archive source): `sha256` optional; "When set, every download is
verified against it and the install is refused on mismatch ... the update signal is the version
string (plugin.json version, else the entry version, else this digest) — changing only the digest
while a version is declared does not trigger an update."

## E3. Plain http
```
(no managed settings)
$ claude plugin marketplace add http://plugins.test/mp/.claude-plugin/marketplace.json
✔ Successfully added marketplace: yl                         <- http marketplace accepted
$ claude plugin install benign@ylhttp        (https marketplace whose archive url is http://)
✘ ... This plugin's marketplace entry is invalid: source.url: Archive URLs must use https:// and
must not point at a loopback, link-local, or cloud-metadata host
(strictKnownMarketplaces = https URL only)
$ claude plugin marketplace add http://plugins.test/mp/.claude-plugin/marketplace.json
✘ ... is blocked by enterprise policy. Allowed sources: https://plugins.test/mp/.claude-plugin/marketplace.json
```

## E4. strictKnownMarketplaces with a url source
managed-settings.json: `{"strictKnownMarketplaces":[{"source":"url","url":"https://plugins.test/mp/.claude-plugin/marketplace.json"}]}`
```
add https://other.test/other/.claude-plugin/marketplace.json
  ✘ Marketplace source 'https://other.test/other/.claude-plugin/marketplace.json' (other.test) is blocked by enterprise policy. Allowed sources: https://plugins.test/mp/.claude-plugin/marketplace.json
add https://plugins.test/mp/.claude-plugin/marketplace.json?x=1
  ✘ Marketplace source 'https://plugins.test/mp/.claude-plugin/marketplace.json?***' (plugins.test) is blocked by enterprise policy. ...
add /srv/s0/www/other
  ✘ Marketplace source 'dir:/srv/s0/www/other' is blocked by enterprise policy. ...
(clean HOME)
add https://PLUGINS.test/mp/.claude-plugin/marketplace.json     -> ✔ added (host case normalized)
add https://plugins.test:443/mp/.claude-plugin/marketplace.json -> ✔ added (default port normalized)
claude plugin marketplace list:
  anthropic-plugin-directory  Source: Built in (Anthropic Directory) — blocked by your organization
```
Already-installed plugins from a marketplace that is not (or no longer) allowed (strict list
naming only `other.test`):
```
debug: Plugin not available for MCP: hooky@yl - error type: marketplace-blocked-by-policy
debug: Registered 0 hooks from 6 plugins            (hooky's SessionStart marker not created)
claude plugin list: hooky@yl  Status: ✘ failed to load  Error: Marketplace 'yl' is not in the allowed marketplace list
```

## E5. blockedMarketplaces, disableCommandPluginSources, disableSideloadFlags (drop-in only)
`/etc/claude-code/managed-settings.d/10-yardlock.json`, no managed-settings.json:
`{"blockedMarketplaces":[{"source":"url","url":"https://other.test/other/.claude-plugin/marketplace.json"}],"disableSideloadFlags":true,"disableCommandPluginSources":true}`
```
add https://other.test/other/.claude-plugin/marketplace.json
  ✘ Marketplace source 'https://other.test/other/.claude-plugin/marketplace.json' is blocked by enterprise policy.
install -y cmdp@cmdmp    (entry {"source":"command","command":"touch /tmp/cmd-source-ran && echo /srv/s0/build/benign"})
  Command-sourced plugins are disabled by your organization's managed settings (disableCommandPluginSources /
  allowManagedHooksOnly). The plugin was not installed or updated and its command was not run.   rc=1, no marker
claude -p hi --plugin-dir /srv/s0/build/benign
  --plugin-dir is disabled by your organization's managed settings (disableSideloadFlags). ...   rc=1
control (drop-in removed): install -y cmdp@cmdmp -> shows the command, installs, /tmp/cmd-source-ran created
```
Shipped schema: `disableSideloadFlags` rejects `--plugin-dir`, `--plugin-url`, `--agents` and non-sdk
`--mcp-config`; it "does not gate other MCP entry points (SDK setMcpServers, claude mcp add, .mcp.json)".
`disableCommandPluginSources` unset follows `allowManagedHooksOnly`. `allowedMarketplaces` and
`additionalMarketplaces` are aliases of `strictKnownMarketplaces` / `extraKnownMarketplaces`.

## E6. Headers / credentials on url marketplace and archive fetches
Shipped schema, url marketplace source: `headers` (record) "Custom HTTP headers (e.g., for
authentication)" and `headersHelper` "Command that prints a JSON object of HTTP headers (e.g. a
short-lived auth token). Its output overrides `headers` and, like `headers`, is inherited by
same-origin archive downloads from this marketplace. Runs from a fixed directory (the Claude config
home ...); it is re-run on later refreshes". Archive source: "Authentication: the entry's own
`headers` / `headersHelper` (bound to this URL), overlaid on the enclosing url-source marketplace's
headers ... when the archive shares its origin." `claude plugin marketplace add <url>` has no
header option; headers come from settings.

managed: `extraKnownMarketplaces` `ylauth` = url + `"headers":{"Authorization":"Bearer static-token"}`,
`ylh` = url + `"headersHelper":"/usr/local/bin/hh.sh"` (prints `{"Authorization":"Bearer helper-token"}`),
both `autoUpdate:true`, both URLs in `strictKnownMarketplaces` (entries without headers).
```
claude plugin marketplace list   -> neither shown yet (CLI does not materialize managed marketplaces)
claude -p hi (session start):
  [reconcile] 2 marketplace(s): ylauth(install), ylh(install)
  Using custom headers: {"Authorization":"[REDACTED]"}   (x2)
  Synced autoUpdate=true from settings for marketplace: ylauth / ylh
claude plugin install benign@ylauth ; claude plugin install hooky@ylh   -> both ✔ (no -y prompt for the managed helper)
server log (path, Authorization):
  /ylauth/.claude-plugin/marketplace.json  Bearer static-token
  /ylh/.claude-plugin/marketplace.json     Bearer helper-token
  /z/benign-1.0.0.zip                      Bearer static-token
  /z/hooky-1.0.0.zip                       Bearer helper-token
/tmp/hh.log: helper-ran ... cwd=/tmp/h4/.claude   (run on each fetch)
```
Persistence: `~/.claude/plugins/known_marketplaces.json` stores the static header in plain text
(`"headers": {"Authorization": "Bearer static-token"}`, `"declaredByManagedSettings": true`);
for `ylh` only the helper path is stored, not its output.

## E7. Installed state
```
~/.claude/plugins/known_marketplaces.json
~/.claude/plugins/marketplaces/yl                 (cached copy of marketplace.json, incl. sha256)
~/.claude/plugins/installed_plugins.json          {"version":2,"plugins":{"benign@yl":[{"scope":"user",
    "installPath":"/home/node/.claude/plugins/cache/yl/benign/1.0.0","version":"1.0.0","installedAt":...,"lastUpdated":...}]}}
~/.claude/plugins/cache/yl/benign/1.0.0/          (extracted tree; .in_use/ marker dir)
~/.claude/settings.json                           enabledPlugins {"benign@yl": true, ...} + extraKnownMarketplaces (user-added)
grep for the sha256 under ~/.claude -> only ~/.claude/plugins/marketplaces/yl
```

## E8. enabledPlugins: false in managed settings (revocation)
drop-in `20-revoke.json`: `{"enabledPlugins":{"hooky@yl":false,"benign@yl":false}}`; user settings still say `true`.
```
claude plugin list        benign@yl Status: ✘ disabled ; hooky@yl Status: ✘ disabled
claude plugin enable hooky@yl
  ✘ Failed to enable plugin "hooky@yl": Plugin "hooky@yl" is blocked by your organization's policy and cannot be enabled
claude -p hi debug:
  Read hooks.json for plugin hooky (enabled=false; will NOT register, plugin is disabled)
  Found 9 plugins (7 enabled, 2 disabled) ; Registered 0 hooks ; marker file not created
```
Files stay in `~/.claude/plugins/cache`. Shipped schema: "Only true turns on a marketplace plugin: a
list of versions is accepted but leaves it off" (the key is per plugin id, not per version).
Managed `enabledPlugins: {"benign@yl": true}` + managed `extraKnownMarketplaces`: in a clean HOME the
first session fetched the marketplace (`plugin-cache-miss`), the next one had
`Added benign@yl with scope managed`; `claude plugin disable benign@yl` ->
`✘ This plugin is managed by your organization. Contact your admin to disable it.`

## E9. Marketplace stops listing a plugin / a version
Plugin name removed from `marketplace.json`, then `claude plugin marketplace update yl`:
```
claude plugin list: benign@yl Status: ✘ failed to load  Error: Plugin benign not found in marketplace yl
claude -p hi debug: Plugin loading errors: Plugin hooky not found in marketplace yl, Plugin benign not found in marketplace yl
                    Registered 0 hooks ; hooky marker not created
```
Entry kept but moved to `version` 1.0.1 (new zip + sha256), installed 1.0.0:
```
claude plugin list: benign@yl Version: 1.0.0 Status: ✔ enabled
claude -p hi debug: Attempting to load skills from plugin benign ... cache/yl/benign/1.0.0/skills   (old version still loads)
(same with managed extraKnownMarketplaces autoUpdate:true; -p session did not update)
claude plugin update benign@yl -> ✔ Plugin "benign" updated from 1.0.0 to 1.0.1 ... Restart to apply changes.
```

## E10. strictPluginOnlyCustomization vs skills and hooks
Debug line `Loaded N unique skills (... user: U, project: P ...)`; plus `Registered N hooks`.
User `settings.json` also had a SessionStart hook (`touch /tmp/user-hook-ran`).
```
value                         user skills  project skills  plugin skills  plugin hook  settings.json hook
(none) / false                1            1               loaded         ran          ran
["skills"]                    0            0               loaded         ran          ran
["hooks"]                     1            1               loaded         ran          blocked
true                          0            0               loaded         ran          blocked
```
Shipped schema: "Array form locks specific surfaces (e.g. ["skills", "hooks"]); `true` locks all
four; `false` is an explicit no-op. Blocked: ~/.claude/{surface}/, .claude/{surface}/ (project),
settings.json hooks, .mcp.json. NOT blocked: managed (policySettings) sources, plugin-provided
customizations." Known surfaces: `skills, agents, hooks, mcp`. Loader (minified JS in the binary):
user skills load only if `!lock("skills") && settingSourceEnabled("userSettings")`, project skills
only if `settingSourceEnabled("projectSettings") && !lock("skills")` — one flag for both; the only
per-source switch is the user-controlled `--setting-sources` CLI flag. No managed key that blocks
user-level skills alone was found (searched for `settingSources`, `skillsDirs` (team-store only),
`disableUserSkills`-like names).

Skills-dir plugins: a folder `~/.claude/skills/sdp/` with `.claude-plugin/plugin.json`,
`SKILL.md` and `hooks/hooks.json` loads as plugin `sdp@skills-dir` (`claude plugin init` scaffolds
this):
```
no managed settings:        Hooks: SessionStart:startup [touch /tmp/skillsdir-hook-ran] (plugin sdp@skills-dir) ... status 0
strictKnownMarketplaces only:            hooks registered 1 (hooky only), skillsdir marker absent, SKILL.md still loads (user: 2)
strictPluginOnlyCustomization ["hooks"]: same (skillsdir hook not run, SKILL.md loads)
```

## E11. What runs on install (deps plugin)
`~/.npmrc` = `registry=https://plugins.test/npm/`:
```
$ claude plugin install deps@yl
✔ Successfully installed plugin: deps@yl (scope: user). The packages it lists are not installed. If it needs those packages, parts of it may not work
server log:
GET /z/deps-1.0.0.zip                     User-Agent: Claude-Code-Plugin-Manager
GET /npm/npm                              user-agent: npm/10.9.9 node/v22.23.5 ...  (npm's own packument)
GET /npm/is-number/-/is-number-7.0.0.tgz  pacote-req-type: tarball  (lockfile's registry.npmjs.org URL rewritten to the configured registry)
/tmp/deps-preinstall-ran, /tmp/deps-postinstall-ran: absent
```
With `~/.npmrc` removed and `npm_config_registry=https://other.test/reg/` in the environment:
`GET /reg/is-number/-/is-number-7.0.0.tgz Host: other.test`. Install of the dependencies failed
(test registry returns 404) but the plugin was installed anyway, with the warning above.
Command in the binary: lockfile-driven only, `npm ci --ignore-scripts --workspaces=false --no-audit
--no-fund ...` for `package-lock.json` / `npm-shrinkwrap.json`, `bun install --frozen-lockfile
--ignore-scripts` for `bun.lock` / `bun.lockb`.

Install-time execution observed overall: `npm ci --ignore-scripts` (above); a `command` source's
command (only after `-y`/consent, and not at all with `disableCommandPluginSources`); a url
marketplace's `headersHelper`. Plugin hooks run at the next session start, before authentication
(hooky's SessionStart marker was created by an unauthenticated `claude -p`).

## Not tested
- Interactive sessions (a TTY run under `script` hung and was killed): background marketplace
  auto-update and plugin auto-update with `autoUpdate: true`, `/plugin` UI flows, `/skills` listing.
- Anything needing a Claude account: `syncClaudeAiPlugins`, claude.ai-synced skills/plugins,
  remote (server-delivered) managed settings, model invocation of a skill.
- A git marketplace for comparison: the tool sandbox refused the command that installed `git` in
  the container, so that line of work was stopped.
- macOS plist / Windows registry delivery of managed settings; plugin with `package.json` and no
  lockfile (code suggests nothing is installed).
