# Checks

A check scans one quarantined version (`core.Artifact`) and returns a verdict with findings. The scan worker runs the
checks named in `YARDLOCK_SCANNERS` (chart `config.scan.scanners`), combines their verdicts into one signed verdict
(`name=status, ...`, ADR 0006) and the policy decides whether the checks that ran are enough (`required_scanners`).
Every check is described once in a registry (ADR 0012); nothing outside a check's own package names it.

## Built-in checks

| Name | Kinds | Formats | Binary / data | Offline DB |
|---|---|---|---|---|
| `integrity` | integrity | all | digests, signatures, provenance | no |
| `npm-heuristics` | malware | npm | install scripts, code and name heuristics, compared with the previous approved version | no |
| `eol` | eol | oci | os-release from the image layers + image env, pinned table `internal/scan/eol/data.json` | no |
| `trivy` | vulnerability | npm, oci | `trivy` (also reports distro EOL) | yes |
| `osv` | vulnerability | npm, go | `osv-scanner` | yes |
| `grype` | vulnerability | npm, oci | `grype` (also reports distro EOL) | yes |
| `trivy-config` | misconfiguration | helm | `trivy config` on the chart (embedded checks) | no |
| `helm-images` | inventory | helm | images referenced by the chart's default values and templates, as info findings | no |
| `noop` | none | all | nothing; development only, never satisfies a requirement | no |

Kinds: `integrity`, `vulnerability`, `malware`, `eol`, `license`, `misconfiguration`, `inventory`. A check may have
several kinds.

Settings are environment variables `YARDLOCK_<KEY>`, listed in [configuration.md](configuration.md#scanning). Vulnerability checks share
`YARDLOCK_VULN_CACHE_DIR` (each keeps its database in its own subdirectory) and have `<CHECK>_BINARY`,
`<CHECK>_FAIL_SEVERITY` (default `critical`) and `<CHECK>_WARN_SEVERITY` (default `high`); `none` disables a threshold.
`YARDLOCK_GRYPE_DB_MAX_AGE` (default `120h`, `0` = off) refuses a stale grype database.

`yardlock vuln-db update` refreshes the databases of the configured checks that have one (`--scanners` overrides);
the chart's `vuln-db-update` CronJob runs it with `config.scan.scanners`. Scan workers never download.

## End of life

The `eol` check needs no vulnerability scanner. It reads the image config env (`NODE_VERSION`, `PYTHON_VERSION`, ...)
and `etc/os-release` (or `usr/lib/os-release`) from the top-most layer that has it, honouring whiteouts, and looks both
up in the dated endoflife.date table: debian, ubuntu, alpine, rhel/ubi, amazonlinux, and the node, python, ruby, golang
and eclipse-temurin runtimes. Each product carries its source URL and retrieval date, which appear in the finding.
Findings are `eol.os` / `eol.runtime`, severity high, verdict `warn`. Trivy and grype report distro EOL too (same
finding IDs); the policy deduplicates by ID and location. `feeds.<feed>.eol: fail` rejects them.

Refresh the table by hand: take the cycles from `https://endoflife.date/api/<product>.json`, update `data.json` and
its `retrieved` date, and run `go test ./internal/scan/eol`.

## npm heuristics

`npm-heuristics` reads the npm tarball without running it (bounded size, entry count and per-file size) and reports
findings with these IDs (`npm-<rule>`). Any finding at high or above makes the verdict `warn` (review).

| Rule | Default | What |
|---|---|---|
| `install-script` / `-new` / `-existing` | medium / high / low | `preinstall`, `install`, `postinstall`, `prepare` script; no baseline / added or changed / unchanged |
| `child-process`, `eval`, `network`, `env-bulk` | medium | loads `child_process`; `eval` or `new Function`; loads `http(s)`, `net`, `dns`, `tls`, `dgram` or fetches a URL; reads the whole `process.env` |
| `sensitive-file` | high | mentions `.npmrc`, `.ssh`, `id_rsa`, `.aws/credentials`, `.env` |
| `base64-exec` | high | base64 decoding within 10 lines of `eval`, `Function(` or `vm.run*`, or of `exec`/`spawn` in a file that mentions `child_process` or `cross-spawn`; on a minified line (1000+ bytes) within 256 bytes |
| `obfuscated` | medium | a 1000+ byte high-entropy line outside `dist`, `build`, `umd`, `esm`, `cjs` |
| `typosquat` / `typosquat-near` | high / medium | name is a homoglyph, separator variant or one edit away from a popular package / two edits away, or `@scope/<popular>` |
| `maintainer-change`, `recent-publish`, `version-jump` | high, medium, medium | maintainers changed (needs a packument source), published under 24h ago, major version more than 5 above the previous approved version |
| `unsafe-path` | critical | tarball entry escapes the package directory |

Code rules read `.js`, `.cjs`, `.mjs`, `.jsx`, `.ts`, `.tsx`, `.mts`, `.cts` and `.sh` files, never TypeScript
declarations (`.d.ts`, `.d.mts`, `.d.cts`), source maps, Markdown, text or licence files, and skip `//` comment
lines. The popular-package list is `internal/scan/npmheur/top.txt`; a name on it is never a typosquat, and
`@types/<name>` (DefinitelyTyped) is never scope confusion.

Code rules are compared with the previous approved version of the same package: the highest approved version below the
scanned one, read from the scan worker's own catalog and quarantine store (no network). A hit on the same line text
of the same file in that version (on a minified line: the same rule anywhere in the same file) is reported as
`<rule>-existing` ("present in 1.2.0") at low (`sensitive-file`, `base64-exec`) or info (the rest); only
behaviour new in this version keeps the rule's severity ("new in this version"). Rejected or unreviewed versions are
never a baseline. Without a baseline, or when its blob has been collected, every hit keeps its severity. A rebuilt
minified bundle that adds a call of a rule it already used is therefore not raised again; review new install scripts
and new files instead.

## Policy: requiring kinds or names

```yaml
required_scanners:
  oci: [integrity, vulnerability, eol]        # any check of each kind
  npm: [integrity, {vulnerability: {min: 2}}, malware]
  terraform: [integrity]
  raw: [integrity]
  go: [integrity, vulnerability]
  terraform-module: [integrity]
  helm: [integrity, misconfiguration]
feeds:
  prod:
    required_scanners: {oci: [integrity, trivy, eol]}   # an exact name pins the tool
```

A deployed policy needs an entry for every enabled format (`YARDLOCK_FORMATS`); the gateway and jobs refuse to load
it otherwise, naming the format. Entries for formats that are not enabled are allowed, and a version of a format
without an entry never auto-approves.

Terraform modules are their own format (`terraform-module`), separate from providers (`terraform`), so a policy can
require different checks for each. For a module, `integrity` re-checks the pinned archive against the source record
stored at ingest (archive digest and, for GitHub sources, the commit the tarball names). No built-in check scans module
code: the `trivy` check runs only its offline vulnerability scanner. To gate modules on misconfigurations, declare an
external check (below) for `terraform-module` and require it by name. External checks receive the module archive as
`{file}` (`.tar.gz` or `.zip`, not unpacked), so the command is a wrapper that unpacks it and runs e.g. `trivy config`
or `checkov` with SARIF output.

- A token that is a kind means "a trusted verdict from at least `min` (default 1) checks of that kind"; otherwise it
  must name a check. Kinds win over names, so a check cannot be named like a kind it does not have.
- Load fails for an unknown name or kind, a check that does not scan the format, `noop`, `min` on a name, or a `min`
  higher than the number of registered checks of that kind for the format.
- A check that ran counts only through the signed combined verdict for the pinned digest. Anything missing
  turns auto-approve into review with rule `scan.required-missing`. Reasons name who satisfied what:
  `checked: eol=warn, grype=fail, integrity=pass; required: integrity (by integrity), vulnerability (by grype), eol (by eol)`.
- Stored verdicts and old policies keep working: their names (`trivy`, `osv`, ...) are still check names.

Swapping trivy for grype: set `YARDLOCK_SCANNERS=integrity,npm-heuristics,eol,grype,osv` (local stack:
`YARDLOCK_LOCAL_SCANNERS`), run `yardlock vuln-db update`, and require kinds rather than `trivy`.

## Adding a built-in check

1. Create a package under `internal/scan/<name>` with a type implementing `core.Scanner` (`Name`, `Applies`, `Scan`).
   Read the artifact only through `core.Artifact.Open`; never reach the network or the database. For external
   binaries use the `internal/scan/vuln` helpers (`Run` for the sandboxed subprocess with a clean environment, a
   private work dir and output limits; `StageNPM`/`StageOCI`; `Finish` for thresholds and the summary).
2. Export a descriptor:

   ```go
   var Check = check.Descriptor{
       Name:     "clamav",
       Kinds:    []check.Kind{check.KindMalware},
       Formats:  []core.Format{core.FormatNPM, core.FormatOCI},
       Settings: []check.Setting{{Key: "CLAMAV_BINARY", Default: "clamscan", Doc: "clamscan binary"}},
       Binaries: []string{"CLAMAV_BINARY"},             // checked with LookPath when the worker starts
       Doc:      "ClamAV signatures over every file",
       New:      func(d check.Deps) (core.Scanner, error) { return New(d.Setting("CLAMAV_BINARY")) },
       UpdateDB: updateDB,                               // optional: called by `yardlock vuln-db update`
   }
   ```

3. Add `clamav.Check` to `descriptors()` in `internal/check/builtin/builtin.go`. That is the only line outside the
   package: config validation, the worker, policy validation, kind resolution and `vuln-db update`
   all read the registry.
4. Tests: unit tests with recorded real output under `testdata/`, a fake binary under `testdata/fakebin`, and real
   binary tests behind the `scanners` build tag.
5. If the check needs a binary in the scanner image, pin it in `hack/tools.env`, verify sha256 and upstream signature
   and licence in `hack/fetch-tools.sh` (fail closed, `docs/runbooks/tool-provenance.md`), and copy it in `Dockerfile`.
6. Document it in the table above and, if it has a database, size `vulnDbUpdate.persistence` in the chart.

## External checks (no code)

`YARDLOCK_CHECKS_FILE` names a YAML file of extra checks that run any command producing SARIF 2.1.0, CycloneDX
(VEX) JSON or OSV JSON. Load the same file on the gateway, the workers and the scan worker: the policy validates and
resolves kinds against it. Example: `examples/checks/external.yaml` (grype through the adapter; a test checks its
results equal the built-in grype check).

- Helm: put the entries in `config.scan.checks`; the chart renders one ConfigMap and mounts it with
  `YARDLOCK_CHECKS_FILE` on gateway, jobs, scan worker and vuln-DB jobs (docs/deploy/kubernetes.md#checks).
- Local stack: write `deploy/local/.state/checks.yaml`; when it exists `deploy/local/compose.checks.yaml` mounts it
  on gateway, jobs and scan. Add the names to `YARDLOCK_LOCAL_SCANNERS` and run `make local-up`.

```yaml
checks:
  - name: grype-vex
    kinds: [vulnerability]
    formats: [npm, oci]
    command: /usr/local/bin/grype
    args: ["-o", "cyclonedx-json", "-q", "{dir}"]   # {dir} {file} {name} {version} {format}
    output: cyclonedx-vex                           # sarif | cyclonedx-vex | osv
    timeout: 5m
    env: [HTTPS_PROXY]                              # allow-list from the worker's environment
    set_env: {GRYPE_DB_AUTO_UPDATE: "false"}
    network: false                                  # default: proxies point at a dead port
    severity: {error: high}                         # tool label -> critical|high|medium|low|info
    thresholds: {fail: critical, warn: high}
    exit_codes: [0]                                 # anything else is a scan error (verdict error -> review)
```

The artifact is staged in a private work dir: npm as the unpacked package (`{dir}`) plus the tarball (`{file}`),
oci as an OCI layout (`{dir}`). The command runs like trivy: no shell, clean environment (only the allow-listed and
set variables, never `YARDLOCK_*`, `PATH` fixed), the timeout, capped output, killed with its process group. Suppressed
SARIF results and CycloneDX analysis states `not_affected`, `false_positive` and `resolved` are dropped. The verdict
is signed like any other.

**The checks file is trusted configuration.** Whoever can change it chooses what runs inside the scan worker, with
the scan worker's access (read-only quarantine, the scan signing key in the same container; see finding F16 of the
[security review](security/review-2026-12.md)), and can make a check
that always passes. Keep it in the same review path as the policy and the chart values. `network: false` is only a
hint to cooperative tools; the scan worker's NetworkPolicy is the real egress control.
