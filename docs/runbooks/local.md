# Local stack

A complete Yardlock in Docker on one machine (developed on colima, aarch64): gateway, both workers, Postgres,
SeaweedFS (S3), a dev OIDC provider and Caddy for TLS, plus a `clients` container with terraform, npm and crane.
Upstreams are the real public registries. Everything lives in `deploy/local/`.

## Start and stop

```sh
make try           # released images (nothing built), lite checks: the quickest start
make try-shell     # clients shell set up as alice (npm, terraform, crane, yardlock CLI) with a walkthrough
make local-up      # build native-arch images from this checkout, every check, generate secrets, start, wait for /readyz
make local-smoke   # end-to-end check, prints a table
make local-logs    # follow all logs
make local-anchor  # sign the audit chain head, then audit verify --anchors
make local-shell   # shell in the clients container
make local-down    # stop; data is kept
make local-reset   # asks, then deletes containers, volumes and deploy/local/.state
```

### Profiles and images

| | `make try` | `make local-up` |
| --- | --- | --- |
| Images | pulled: `ghcr.io/blackwebwolf/yardlock{,-scanner,-devidp}:<latest tag>` (`YARDLOCK_LOCAL_VERSION`, `YARDLOCK_LOCAL_REGISTRY` override) | built from this checkout |
| Checks | `integrity,npm-heuristics,eol` | `integrity,npm-heuristics,eol,trivy,osv` |
| Policy | `examples/policy/try.yaml` (no vulnerability check required; not for production) | `examples/policy/standard.yaml` |
| First start | no vulnerability databases | downloads about 2.2 GB of databases |

`YARDLOCK_LOCAL_PROFILE` (`try`/`full`) and `YARDLOCK_LOCAL_IMAGES` (`release`/`build`) choose these by hand; the
choice is saved in `.state/` like the host name, and `YARDLOCK_LOCAL_SCANNERS` still overrides the check set. The
`clients` image is always built locally (small). The `yardlock` CLI in the clients container is copied from the
gateway image on every start, so it always matches the server.

### The try-out shell

`make try-shell` (same as `make local-shell`) opens a shell whose profile (`deploy/local/try/profile.sh`) writes
`~/.npmrc`, `~/.terraformrc`, a `main.tf` and a crane login for alice and the `sandbox` feed, exports `YARDLOCK_URL`
and `YARDLOCK_TOKEN` for the CLI, and prints a short walkthrough. `YARDLOCK_TRY_USER` and `YARDLOCK_TRY_FEED`
choose another user or feed, e.g. `bash -c '. deploy/local/lib.sh && dc exec -e YARDLOCK_TRY_FEED=prod clients sh'`.
Non-interactive commands (`make local-smoke`) do not read it.

Run compose by hand through the scripts' environment: `bash -c '. deploy/local/lib.sh && dc ps'`. Plain
`docker compose -f ...` does not know the saved host name.

With colima the scripts pick `~/.colima/default/docker.sock` when `DOCKER_HOST` is unset. `SKIP_BUILD=1 make local-up`
reuses the images already built.

## URLs

| What | URL |
| --- | --- |
| UI and API | https://yardlock.localhost:8443 |
| Dev IdP (login page, discovery) | https://yardlock.localhost:8443/idp/ |
| S3 (presigned downloads only) | https://s3.yardlock.localhost:8443 |

Only `127.0.0.1:8443` is published. Caddy's internal CA signs the certificates; its root is exported to
`deploy/local/.state/ca.crt` and is not installed in any trust store. Use `curl --cacert deploy/local/.state/ca.crt`,
or accept the warning in the browser (browsers resolve `*.localhost` to 127.0.0.1 themselves). To trust it in a
browser profile, import that file there by hand.

## Another host name

Google OAuth rejects redirect URIs on `.localhost`, so testing Google sign-in needs a name under a public domain
(docs/runbooks/google-sign-in.md, section 4). The name is configurable:

```sh
# 1. /etc/hosts (by hand; the scripts never edit it):
127.0.0.1 yardlock.example.com s3.yardlock.example.com
# 2.
YARDLOCK_LOCAL_HOST=yardlock.example.com make local-up
```

`make local-up` stops and prints the exact `/etc/hosts` line when the name does not resolve to 127.0.0.1
(`YARDLOCK_LOCAL_SKIP_HOST_CHECK=1` skips the check, for CI). The choice is saved in `.state/hostname`, so later
`make local-*` runs keep it; set `YARDLOCK_LOCAL_HOST=yardlock.localhost` once to go back. Changing the name needs no
`local-reset`: the same Caddy root signs the new certificates (so `ca.crt` stays valid), the dev IdP issuer and redirect
URI are rewritten in the saved secrets (database passwords, keys and tokens are kept), and the stack is recreated.
Existing UI sessions end. Dev users keep their `@yardlock.localhost` emails: they are identities, not hosts, and
group assignments for Google emails are unaffected.

| Variable | Default | Meaning |
| --- | --- | --- |
| `YARDLOCK_LOCAL_HOST` | saved choice, else `yardlock.localhost` | host name; S3 is `s3.<host>` |
| `YARDLOCK_LOCAL_PORT` | `8443` | port Caddy listens on and the Mac publishes (127.0.0.1) |
| `YARDLOCK_LOCAL_PUBLIC_PORT` | `YARDLOCK_LOCAL_PORT`, saved | port in every URL; `443` drops it from the URL (tunnel) |
| `YARDLOCK_LOCAL_PROJECT` | `yardlock-local` | compose project name |
| `YARDLOCK_LOCAL_STATE_DIR` | `deploy/local/.state` | secrets, CA and saved choices |
| `YARDLOCK_LOCAL_SKIP_HOST_CHECK` | unset | `1` skips the /etc/hosts check |

A second stack next to the first (for tests) needs its own project, state directory and port, for example
`YARDLOCK_LOCAL_PROJECT=yl-test YARDLOCK_LOCAL_PORT=9443 YARDLOCK_LOCAL_STATE_DIR=/tmp/yl-test-state`.

### Docker pulls from the host daemon

The `clients` container already trusts the CA and resolves the name through compose network aliases. The Docker
daemon in the colima VM does neither (this was also true for `yardlock.localhost`: a daemon pull never worked without
these steps). The VM reaches the published port on its own 127.0.0.1, so inside the VM the name must map to
127.0.0.1 and the daemon must trust the CA. By hand, once per host name:

```sh
colima ssh -- sudo sh -c 'echo "127.0.0.1 yardlock.example.com" >> /etc/hosts'
colima ssh -- sudo mkdir -p /etc/docker/certs.d/yardlock.example.com:8443
colima ssh -- sudo tee /etc/docker/certs.d/yardlock.example.com:8443/ca.crt < deploy/local/.state/ca.crt
docker pull yardlock.example.com:8443/sandbox/library/alpine:3.20
```

(`certs.d` is read per pull; no daemon restart. The VM's `/etc/hosts` is regenerated when colima restarts, so repeat
the first line then.) Without these steps use `crane` in the `clients` container (`make local-shell`). These steps
were not run here; verify them on your machine.

### Containers, builds and kind reaching the stack

Inside a container `yardlock.localhost` is the container itself, not the stack, and the stack's port is published
on the VM's (or Linux host's) 127.0.0.1 only. Three ways in:

- **The stack's `clients` network.** `docker run --network yardlock-local_clients ...` (or `docker network connect
  yardlock-local_clients <container>`) resolves `yardlock.localhost` and `s3.yardlock.localhost` to Caddy through the
  compose aliases, on the same port. The network is internal: a container that needs other internet access joins it
  as a second network.
- **Host networking.** On colima a `docker build` cannot reach the stack from the default build network; build with
  `docker build --network host --add-host yardlock.localhost:127.0.0.1 ...`, so `RUN npm ci` and `FROM` pulls from
  the gateway reach the VM's published port.
- **`host.docker.internal`.** Containers on any bridge network reach the host there (Docker Desktop and colima map
  it; on Linux add `--add-host host.docker.internal:host-gateway`). Map the stack's names to it:
  `--add-host yardlock.localhost:host-gateway --add-host s3.yardlock.localhost:host-gateway`.

kind has no `extraHosts`, so map the names inside each node after `kind create cluster` (repeat after a node
restart):

```sh
for n in $(kind get nodes); do
  docker exec "$n" sh -c 'ip=$(getent ahostsv4 host.docker.internal | awk "NR==1{print \$1}");
    echo "$ip yardlock.localhost s3.yardlock.localhost" >> /etc/hosts'
done
```

The node's containerd also needs the CA and, for Docker Hub names, the mirror file: `yardlock setup containerd
--url https://yardlock.localhost:8443 --ca deploy/local/.state/ca.crt` prints `hosts.toml`; copy it and the CA into
`/etc/containerd/certs.d/docker.io/` of each node. Pods pull with an `imagePullSecret` holding a token (containerd's
`hosts.toml` carries no credentials). In every case the client must also trust `deploy/local/.state/ca.crt`.

### Client configuration on the Mac

`yardlock setup <format> --url https://yardlock.localhost:8443 --feed sandbox --ca deploy/local/.state/ca.crt`
prints the npm, Go, Terraform, Helm, Docker or containerd configuration for the stack (`--write` writes the npmrc,
terraformrc and `GOAUTH` helper into `~/.config/yardlock`; see [CLI](../cli.md#client-configuration-yardlock-setup)).
npm takes the CA from `cafile=`. Go, Terraform and Helm on macOS ignore `SSL_CERT_FILE` and trust only the keychain;
`setup` prints the `security add-trusted-cert` command for the CA but never runs it. Trusting it lets that CA sign
any host for your account; the alternative is running those tools in the `clients` container.

## Through a Cloudflare Tunnel

To reach the stack from outside the laptop, run `cloudflared` on the Mac and publish the hostname through it.
Documentation only: nothing here creates Cloudflare resources.

1. Start the stack with the public name and the edge port: `YARDLOCK_LOCAL_HOST=yardlock.example.com
   YARDLOCK_LOCAL_PUBLIC_PORT=443 make local-up`. The URLs, the dev IdP issuer and the S3 endpoint then carry no port;
   Caddy still listens on 8443 locally. Keep the `/etc/hosts` line so the Mac itself also resolves the name.
2. `cloudflared` ingress (one rule per hostname; `s3.` only if needed, see below):

   ```yaml
   ingress:
     - hostname: yardlock.example.com
       service: https://localhost:8443
       originRequest:
         originServerName: yardlock.example.com
         caPool: /absolute/path/to/deploy/local/.state/ca.crt
     - hostname: s3.yardlock.example.com
       service: https://localhost:8443
       originRequest:
         originServerName: s3.yardlock.example.com
         caPool: /absolute/path/to/deploy/local/.state/ca.crt
     - service: http_status:404
   ```

   Prefer `caPool` (the local Caddy root, which signs both names). `noTLSVerify: true` also works but accepts any
   certificate on localhost:8443.
3. Blob downloads are redirected, not proxied: with the S3 backend the npm, terraform, raw and OCI adapters answer
   with a `302` to a presigned `https://s3.<host>/...` URL. Clients outside the laptop therefore need the `s3.<host>`
   hostname through the tunnel too (and no login in front of it); clients on the laptop can keep resolving it
   through `/etc/hosts`. Presigned URLs carry their own signature.
4. Put a Cloudflare Access self-hosted application with an email-allow policy in front of
   `yardlock.example.com`. Without it the stack, including the dev IdP login page, is on the internet.
5. Access blocks non-browser clients (docker, npm, terraform), which cannot do its login. Options:
   - Bypass policy on the package API paths (`/v2/*`, `/<feed>/npm/*`, `/<feed>/terraform/*`, `/<feed>/raw/*`): they
     carry their own bearer-token auth, but are then reachable by anyone holding a token or finding a bug.
   - Access service tokens (`CF-Access-Client-Id` / `-Secret` headers): tightest, but docker, npm and terraform
     cannot send custom headers on every request without a wrapper.
   - Keep clients local through `/etc/hosts`: nothing package-related is exposed; only the browser UI goes through
     the tunnel. Simplest for this test.
6. Google's redirect URI is `https://yardlock.example.com/auth/callback` (no port).

## Users

Passwords are random per install, in `deploy/local/.state/passwords`; API tokens (`ylk_...`) for the same users are in
`deploy/local/.state/tokens.env`. Both are 0600 and never printed by the scripts.

| User | Groups | Can |
| --- | --- | --- |
| alice | developers, yardlock-seeders | request; seed requests pass a policy seed gate for `yardlock-seeders` |
| bob | developers, sandbox-approvers, staging-approvers | approve sandbox and staging |
| carol | prod-approvers | approve prod |
| dana | ai-tooling, revokers | revoke |
| eve | admins, auditors | admin, audit |
| frank | none | nothing until an admin grants a group ("Waiting for access") |
| grace | staging-approvers, prod-approvers | second approver, e.g. for promotions filed by bob or carol |

The IdP (`cmd/devidp`, build tag `devidp`) keeps sessions and its signing key in memory: restarting it logs everyone
out of the UI. It is never part of the `yardlock` binary or the `yardlock` image (`cmd/yardlock` has a test for that);
it ships only as the separate `yardlock-devidp` image (Dockerfile target `devidp`) for test installs.

Every user gets an API token. Users added to `users.json` after the secrets were generated, and changed groups, reach
the stack on the next `make local-up`: `init.sh` runs `devidp sync-users`, which adds a password and token for each
new user and keeps the existing ones, then restarts the stack once so the containers remount the secrets. A stack
created before this (for example without `frank` and `grace` in `tokens.env`) catches up the same way; it needs a
`yardlock-devidp` image that has `sync-users` (`make local-up` builds it; `make local-reset` also works).

The seed gate is off in `examples/policy/standard.yaml`. To demo it, use a policy with
`feeds.<feed>.seed: {groups: [yardlock-seeders]}` (`YARDLOCK_LOCAL_POLICY`, below): alice's `yardlock seed` requests
then skip review when their checks pass.

## Second stack for the e2e suite

`make e2e-local-up` starts another stack next to this one (compose project `yl-e2e`, port 9443, image tag `e2e`, state
in `deploy/e2e/.state/local-stack`, its own volumes; set `YARDLOCK_E2E_HOST` for another host name), with an extra
provider `e2e-strict` that requires a group. `make e2e-local` runs the e2e suite
([docs/testing.md](../testing.md#end-to-end-suite)) against it; `make e2e-local-down` deletes it. Image tags of any
stack follow `YARDLOCK_LOCAL_TAG` (default `local`).

## Feeds and policy

`deploy/local/feeds.yaml` is the `YARDLOCK_FEEDS_FILE` (`YARDLOCK_LOCAL_FEEDS=/path/feeds.yaml` replaces it): `sandbox` (no release-age gate, approved by
sandbox-approvers), `staging` and `prod` (7-day minimum release age, protected refs required). Edit it and restart the
gateway (`bash -c '. deploy/local/lib.sh && dc restart gateway'`) to apply; changes are audited as `feed.update`.
The policy is `examples/policy/standard.yaml`: sandbox versions are auto-approved only when every required scanner
(`required_scanners` by kind: oci needs integrity + vulnerability + eol, npm integrity + vulnerability + malware,
terraform and raw integrity, go integrity + vulnerability, helm integrity + misconfiguration; docs/checks.md) passed; end-of-life OS or runtime (`eol.*` findings) goes to review, and
prod rejects it. Everything else goes to review. Each item's outcome reasons say what ran, e.g. `checked:
integrity=pass; required: integrity (by integrity), vulnerability, eol; missing: vulnerability, eol; no vulnerability
scan`.

Checks are `integrity,npm-heuristics,eol,trivy,osv,trivy-config,helm-images` (`YARDLOCK_LOCAL_SCANNERS` overrides, e.g.
`integrity,npm-heuristics,eol,grype,osv` swaps trivy for grype; without any vulnerability check oci or npm versions
always go to review). Vulnerability checks scan offline: `make local-up` downloads the databases of the configured
checks into the `scan_tmp` volume (`/tmp/vuln`; trivy + osv about 2.2 GB, grype about 3.5 GB more) with `yardlock
vuln-db update`, at most once a day per check set (`YARDLOCK_VULN_DB_REFRESH=1` forces a refresh). External checks
(docs/checks.md): write `deploy/local/.state/checks.yaml` and name them in `YARDLOCK_LOCAL_SCANNERS`; while the file
exists every `dc` call adds `compose.checks.yaml`, which mounts it on gateway, jobs and scan.

`YARDLOCK_LOCAL_POLICY` and `YARDLOCK_LOCAL_FEEDS` replace the policy and the feeds file (absolute or relative to the
directory you run `make` from). They are not saved: set them on every `make local-up` (or `dc up`) that should keep
them, since recreating gateway and jobs without them mounts the defaults again. A feed's `mode` (shadow or enforce)
is read at start, so a new shadow feed needs the feeds file change and a gateway and jobs restart, not only
`yardlock feeds apply`.

```sh
YARDLOCK_LOCAL_FEEDS=$PWD/my-feeds.yaml YARDLOCK_LOCAL_POLICY=$PWD/my-policy.yaml make local-up
```

## Notifications

Write the sinks file ([notifications](../notifications.md)) to `deploy/local/.state/sinks.json`, readable by the
container user (`chmod 0644`; the state directory itself stays 0700). While it exists every `dc` call adds
`compose.sinks.yaml`, which mounts it on gateway and jobs as `YARDLOCK_NOTIFY_SINKS_FILE` and maps
`host.docker.internal` to the host (`host-gateway`, needed on Linux), so a receiver on the Mac is reachable at
`http://host.docker.internal:<port>/...`. Recreate gateway and jobs to apply:
`bash -c '. deploy/local/lib.sh && dc up -d gateway jobs'`.

## Local upstream registry

An optional `registry:2` (compose profile `upstream`, plain HTTP) acts as an upstream you control, for example to
move a tag upstream and show that Yardlock keeps serving the approved digest and refuses the new one until it is
requested. Gateway and jobs know it as `upstream.localhost` (`YARDLOCK_OCI_ENDPOINTS=upstream.localhost=upstream.localhost:5000`,
the stack's default; `YARDLOCK_LOCAL_OCI_ENDPOINTS` replaces the list). Plain HTTP is used because the endpoint ends
in `.localhost`.

```sh
bash -c '. deploy/local/lib.sh && dc --profile upstream up -d upstream-registry'
crane copy alpine:3.20 localhost:5001/demo/app:1.0 --insecure      # published on 127.0.0.1:5001 (YARDLOCK_LOCAL_UPSTREAM_PORT)
yardlock request pkg oci upstream.localhost/demo/app 1.0 --feed sandbox --reason "demo"
crane pull yardlock.localhost:8443/sandbox/upstream.localhost/demo/app:1.0 app.tar   # from the clients container
crane copy alpine:3.21 localhost:5001/demo/app:1.0 --insecure      # move the tag upstream
```

Approval is per digest and the tag is only an alias, so the moved tag does not inherit the approval; what pulls of
the tag and of the old digest return is described in [Docker/OCI](../clients/docker.md#buildkit--dockerfile). The
registry's data is in the `upstream_registry` volume; `dc --profile upstream stop upstream-registry` stops it.

## Using the clients

```sh
make local-shell
```

The `clients` container sits on an internal network that reaches only Caddy and trusts only the local CA, so every
fetch goes through Yardlock. Tokens are in `/run/secrets/yardlock/tokens.env`. See `deploy/local/smoke/client.mjs` for
working terraform (`network_mirror` + `credentials`), npm (`.npmrc`) and crane (`auth login`) configurations.

## What the smoke test checks

1. Every user's `/me` groups; the UI login redirects to the dev IdP.
2. Unapproved versions are refused with the request link: terraform `hashicorp/null 3.2.3`, npm `is-number@6.0.0`,
   OCI `library/alpine:3.20`.
3. alice requests `hashicorp/null 3.2.4`, `is-number@7.0.0` and `hello-world:latest` into sandbox; the jobs worker
   fetches and the scan worker scans them; the policy auto-approves what passed every required scanner (bob approves
   anything left in review).
4. `terraform init`, `npm install` and `crane pull` succeed through the sandbox feed.
5. A prod request for `is-number@7.0.0` needs review: alice cannot approve her own request, bob (not a prod approver)
   gets 403, carol approves, and `npm install` from prod then works.
6. `audit anchor` signs the chain head and `audit verify --anchors` passes.

A run makes a handful of requests to registry.terraform.io, registry.npmjs.org and Docker Hub. Carol's prod approval
expires after 5 minutes so that the next run exercises the prod flow again; a rerun within those 5 minutes fails the
prod steps.

## Memory

Measured with `docker stats --no-stream` right after a passing smoke run (2026-12-09, colima aarch64):

| Service | Memory | Limit |
| --- | --- | --- |
| seaweedfs | 197 MiB | 384 MiB |
| postgres | 52 MiB | 320 MiB |
| jobs | 24 MiB | 384 MiB |
| clients | 19 MiB | 768 MiB |
| caddy | 18 MiB | 96 MiB |
| scan | 17 MiB | 1536 MiB |
| gateway | 15 MiB | 384 MiB |
| devidp | 2 MiB | 64 MiB |
| **total** | **~345 MiB** | |

The limits are compose `deploy.resources.limits`; the clients and scan containers peak while terraform, npm or a
scanner runs. The scan worker idles at ~18 MiB; with trivy and osv its cgroup peak over a smoke run plus a
`node:14-alpine` scan was 590 MiB, and `yardlock vuln-db update` peaks near 900 MiB while osv-scanner unpacks the npm
database (2026-12-09), hence 1536 MiB. Scans and databases use the disk-backed `/tmp` volume, not memory.

## Troubleshooting

- `make local-up` stops at "gateway did not become ready": it prints the gateway and migrate logs.
- Sign-in answers 503 "sign-in provider unavailable": the gateway could not read the IdP discovery document and
  retries it on each sign-in, so check `devidp` and `caddy`.
- Secrets are generated once into `deploy/local/.state/secrets.tar` and copied into the `secrets` volume (colima's
  file sharing cannot give 0600 files to the container users). Delete `.state` only with `make local-reset`.
- npm signature keys are pinned in `deploy/local/npm-keys.json` (a copy of `registry.npmjs.org/-/npm/v1/keys`,
  including the key that expired on 2025-01-29, which still verifies versions published before then).
