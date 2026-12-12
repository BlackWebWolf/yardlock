## What and why

<!-- What changes, and why. Link the issue if there is one ("Fixes #123"). -->

## How it was verified

<!-- Tests added or run, manual checks, local stack or e2e runs. -->

## Checklist

- [ ] `make ci-local` passes (and `make ui-build ui-test` if `web/` changed)
- [ ] Tests cover the changed behaviour
- [ ] Docs updated if behaviour, configuration or the Helm chart changed
- [ ] `CHANGELOG.md` has an entry under **Unreleased** if users will notice the change
- [ ] Security impact considered (approval gate, digest pinning, four-eyes approval, audit trail)
