# Security policy

Yardlock is a security control. A bypass of the approval gate, the digest pinning, the scan verdict signatures
or the audit chain counts as a vulnerability, even if nothing crashes.

## Reporting a vulnerability

Please report it privately through GitHub. Open the repository's **Security** tab and choose
**Report a vulnerability** (GitHub private vulnerability reporting). Do not open a public issue, pull request or
discussion for a suspected vulnerability.

Include what you can of:

- the affected version or commit, and how Yardlock was deployed (Helm chart, local stack, binary);
- the steps to reproduce, or a proof of concept;
- the impact as you see it (for example: an unapproved version is served, a requester approves their own request,
  an audit entry can be rewritten unnoticed).

## What to expect

Yardlock is maintained by a small team, so these are targets, not guarantees:

- an acknowledgement within 5 business days;
- a first assessment (confirmed or not, and a severity) within 15 business days;
- for a confirmed issue, a fix or mitigation in a release, then a GitHub security advisory that credits you
  unless you prefer otherwise.

Please allow a reasonable time for a fix before you disclose publicly. We will agree on a date with you.

## Supported versions

Only the latest minor release (currently `0.1.x`) receives security fixes. Before 1.0, fixes are not backported
to older minor versions.

## Verifying release images

The `image.yml` workflow signs release images with keyless cosign, and each platform manifest carries an SPDX
SBOM attestation. Deploy by digest and verify the signature first. The command is in
[docs/runbooks/vuln-db-artifact.md](docs/runbooks/vuln-db-artifact.md#images).
