# My install was blocked

Your organisation routes package downloads through Yardlock, which serves only versions someone approved for the
environment (the *feed*: `sandbox`, `staging` or `prod`). A version nobody has approved yet is refused. That is
expected: request it, and policy or an approver decides.

## Find your error

| Client | What you see | Request link in the output? |
|---|---|---|
| npm, no version of the package approved | `npm error 404 Not Found - GET https://<host>/<feed>/npm/<name> - no approved version of <name> in this feed; request it at https://<host>/requests/new?...` | yes |
| npm, other versions approved | `npm error code ETARGET` / `No matching version found for <name>@<version>` | no: use `yardlock why` |
| npm, version from an existing lockfile | `404 Not Found - GET .../-/<name>-<version>.tgz - version <version> of <name> is not approved in this feed; request it at ...` | yes |
| Go | `404 Not Found` followed by `server response: yardlock: <module>@<version> is not approved in this feed; request it at ...` | yes |
| Docker, containerd, crane | `manifest unknown: not approved in this feed; request it at ...` (the exact wording depends on the client) | yes |
| Helm | `404` with `not approved in this feed` and `request it at: ...` | usually |
| Terraform providers | `provider registry.terraform.io/<ns>/<type> was not found in any of the search locations` | no: use `yardlock why` |
| Terraform modules | `There is no available version of module ... which matches the given version constraint` | no: use `yardlock why` |
| `curl` / `wget` (raw files) | `404` with `not approved in this feed: <key>` and `request it at: ...` | yes |

When a version is approved in some feeds but not yours, the message is the same: each feed is decided on its own.

## Request it

**With the link:** open it. The request form is filled in with the package, version and feed. Add a reason (what
you need it for) and submit.

**Without a link:** open the web UI, go to *Requests → New*, and enter the format, name and version. Or use the CLI:

```sh
yardlock why npm lodash 4.17.21 --feed prod
```

`yardlock why` shows the version's state in each feed and the next step. It prints the exact
`yardlock request pkg ...` command and the form link, or tells you why the version cannot be requested (for
example, it was revoked, with who revoked it and why). The CLI needs `YARDLOCK_URL` and `YARDLOCK_TOKEN`; see
[docs/cli.md](cli.md).

## What happens next

- The version is fetched, pinned by digest and checked.
- Policy decides: in `sandbox`, a clean version is usually approved within minutes. In `staging` and `prod`,
  releases younger than the feed's release-age gate (7 days by default) are held, and anything the policy does not
  approve automatically goes to the feed's approvers. You can never approve your own request.
- A request for `prod` is decided one feed at a time: `sandbox`, then `staging`, then `prod`. You can use the
  version in each feed as soon as that step is approved.
- The request page shows where it is and why. Run the install again once your feed's step is approved.

## Urgent?

For an incident, a break-glass request is decided faster but is flagged, notified and audited, and still needs
someone other than you to approve it. See [break-glass](runbooks/break-glass.md).

## It was refused, not just missing

- **Rejected:** a check failed or an approver rejected it. The request page says why. Pick another version.
- **Revoked:** the version was withdrawn, for example after an advisory. `yardlock why` shows who revoked it and
  the reason. Move to another version; a revoked version cannot be requested again.
- **Expired:** approvals expire after a while (a year in `prod` by default). Request it again.
