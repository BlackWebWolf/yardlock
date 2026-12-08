# Yardlock docs

- [product.md](product.md), [decisions.md](decisions.md), [adr/](adr/): what we build and why.
- Client setup: [Terraform](clients/terraform.md), [npm](clients/npm.md), [Docker/OCI](clients/docker.md), [raw downloads](clients/raw.md).
- Runbooks: [break-glass](runbooks/break-glass.md), [digest mismatch](runbooks/digest-mismatch.md), [restore](runbooks/restore.md), [upgrade](runbooks/upgrade.md), [key rotation](runbooks/key-rotation.md), [signing key changed](runbooks/signing-key-changed.md).

## Implementation status

Docs describe the target behaviour of the code in this repo. Current gaps, marked "planned" where they matter:

- `yardlock serve` currently mounts health, metrics and the auth/session routes only. Wiring the format adapters (`/{feed}/terraform|npm|oci|raw/...`), the REST API from `api/openapi.yaml` and the DB-backed token store into `serve` is planned.
- `yardlock migrate` and `yardlock worker` do not exist yet. Existing commands: `version`, `serve`, `audit verify`.
- Every client-facing error carries the request URL (`X-Yardlock-Request-URL` header and `request_url` in the body where the format has a body).
