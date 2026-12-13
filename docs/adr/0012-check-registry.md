# ADR 0012: Check registry and kind-based scan requirements

Status: accepted (2026-12-12)

## Context
"Can we swap trivy for grype?" needed edits in a dozen places: worker construction, config validation, the policy's
format table, the hard-coded "vulnerability scanner" list, the vuln-db CLI, the chart job and the local stack. Policies
named tools (`oci: [integrity, trivy]`), so a swap also broke every policy, and EOL detection lived inside trivy.

## Decision
1. Every check is a `check.Descriptor` (name, kinds, formats, settings with defaults, required binaries, constructor,
   optional DB updater) registered in one list, `internal/check/builtin`. Worker construction, config validation,
   policy validation and kind resolution, and `yardlock vuln-db update` derive from it; the chart's DB
   job passes `config.scan.scanners`. No scanner name appears outside its own package.
2. Kinds: integrity, vulnerability, malware, eol, license. `required_scanners` accepts kinds, `{kind: {min: N}}` and
   exact names. A kind needs `min` distinct checks of that kind with a trusted verdict; outcome reasons name the checks
   that satisfied each requirement. The required-checks rule is unchanged: missing = review `scan.required-missing`, `noop` (inert, no kinds)
   never counts, verdicts stay signed and bound to version and digest.
3. EOL is its own check (`eol`, oci) from os-release in the layers and the dated endoflife.date table. trivy and grype
   still report distro EOL with the same finding IDs; the engine deduplicates.
4. grype is a built-in vulnerability check (npm, oci), shipped in the scanner image with sha256 + cosign-signed
   checksums + Apache-2.0 licence verification.
5. External checks come from `YARDLOCK_CHECKS_FILE`: a command with placeholders whose SARIF 2.1.0, CycloneDX VEX or
   OSV output becomes findings, run in the same sandbox as trivy. The file is trusted configuration.

## Consequences
- Adding a check is one package plus one registration line (`docs/checks.md`).
- Old policies and stored verdicts keep working: names are still valid tokens and the verdict format is unchanged.
- Example policies require kinds, so operators can swap tools without touching policy.
- The policy must see the same registry as the scan worker: external checks have to be loaded on every role.
- A check's binary must exist when the worker starts (LookPath), so a misconfigured image fails fast.
