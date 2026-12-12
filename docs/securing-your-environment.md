# Securing your environment: make Yardlock the only way in

Yardlock only protects you if clients cannot go around it. Client settings alone are not enough: `GOPROXY=...,direct`,
Docker's mirror fallback to Docker Hub and a one-off `npm config set registry` all skip the gateway. Enforcement has
four layers, in order of importance:

1. **Network egress:** public registries are unreachable; Yardlock is the only way out.
2. **Client configuration:** the right registry is the default everywhere.
3. **Kubernetes nodes and admission:** only images from Yardlock can run.
4. **CI:** build runners have no direct internet, and lockfiles are checked.

Roll out in this order without breaking builds: shadow mode, seed what you use, enforce per feed, then close the
network (see [Rollout](#rollout)).

## 1. Network egress (the actual enforcement)

Block the public registries for everything except Yardlock itself:

| Ecosystem | Hosts to block |
|---|---|
| npm | `registry.npmjs.org` |
| Go modules | `proxy.golang.org`, `sum.golang.org` (Yardlock passes the checksum database through) |
| Containers | `registry-1.docker.io`, `auth.docker.io`, `production.cloudflare.docker.com`, `ghcr.io`, `pkg-containers.githubusercontent.com`, `quay.io`, `gcr.io`, `*.pkg.dev`, `public.ecr.aws` |
| Terraform / OpenTofu | `registry.terraform.io`, `releases.hashicorp.com`, `registry.opentofu.org` |
| Helm | `get.helm.sh` and the chart repositories you proxy (e.g. `charts.jetstack.io`) |
| Archives behind modules | `codeload.github.com`, `objects.githubusercontent.com` |

**Laptops.** Use a secure web gateway enforced by MDM (for example Cloudflare Gateway with WARP, Zscaler or Netskope)
with DNS and HTTP policies that block these hosts for managed devices. Make the gateway a device-posture requirement,
so the block holds off the VPN too.

**Kubernetes and CI networks.**
- Keep nodes in private subnets with no general internet egress, or send egress through a domain allowlist (for
  example AWS Network Firewall). Allow Yardlock's upstreams only from the Yardlock workloads.
- Inside the cluster, use NetworkPolicies (or Cilium/Calico FQDN policies) so workloads can reach the Yardlock
  service, not the internet. The Yardlock chart already limits its own egress per component
  (`networkPolicy.*` in [values.yaml](../deploy/helm/yardlock/values.yaml)).

**GitHub is the hard case.** Developers need `github.com` for code, but release assets and `codeload` tarballs are
also how Go modules (`direct`) and Terraform modules reach the internet. Block `codeload.github.com` and
`objects.githubusercontent.com` for everything except Yardlock, and accept that manual release downloads go through
an exception process.

## 2. Client configuration (make the gateway the default)

Ship these through MDM profiles, golden images, dotfiles and CI base images. Replace `yardlock.example.com` and the
feed name, or let `yardlock setup <npm|go|terraform|helm|docker|containerd|all> --feed prod` print them for your
server ([CLI](cli.md#client-configuration-yardlock-setup)). Tokens stay references to `YARDLOCK_TOKEN`.

```ini
# npm: global npmrc (npm config get globalconfig)
registry=https://yardlock.example.com/prod/npm/
//yardlock.example.com/prod/npm/:_authToken=${YARDLOCK_TOKEN}
```

```sh
# Go: never append ",direct"; leave GOSUMDB at its default (checked through the gateway)
export GOPROXY=https://yardlock.example.com/prod/go
```

```hcl
# Terraform / OpenTofu: ~/.terraformrc (TF_CLI_CONFIG_FILE in CI)
provider_installation {
  network_mirror { url = "https://yardlock.example.com/prod/terraform/providers/" }
}
host "registry.terraform.io" {
  services = { "modules.v1" = "https://yardlock.example.com/prod/terraform-module/v1/" }
}
```

```sh
# Helm
helm repo add jetstack https://yardlock.example.com/prod/helm/jetstack --username token --password "$YARDLOCK_TOKEN"
```

Containers: reference images through the feed (`yardlock.example.com/prod/library/nginx:1.27`) or configure the
default feed as a mirror (see [Docker/OCI](clients/docker.md)). Per-format details: [npm](clients/npm.md) ·
[Go](clients/go.md) · [Terraform](clients/terraform.md) · [Helm](clients/helm.md) · [Docker/OCI](clients/docker.md).

These settings are defaults. Anyone can override them, which is why layer 1 exists.

## 3. Kubernetes nodes and admission

**Redirect pulls on every node.** Set a default feed on the gateway (`YARDLOCK_OCI_DEFAULT_FEED=prod`, Helm
`config.oci.defaultFeed`) and point containerd's Docker Hub entry at Yardlock itself, so there is no fallback to
Docker Hub. `/etc/containerd/certs.d/docker.io/hosts.toml`, with `config_path = "/etc/containerd/certs.d"` set for the
CRI registry plugin:

```toml
server = "https://yardlock.example.com"   # not registry-1.docker.io, which containerd would fall back to

[host."https://yardlock.example.com"]
  capabilities = ["pull", "resolve"]
```

`yardlock setup containerd` prints this file for your server. With layer 1 in place, a node cannot pull `nginx:latest` from Docker Hub even if a manifest asks for it. On EKS, put
this in the node launch template or nodeadm configuration. Details: [Docker/OCI](clients/docker.md).

**Node credentials.** `hosts.toml` cannot carry credentials, so node pulls through the mirror arrive without a
token. Three options, from narrowest:

1. **imagePullSecrets** with a Yardlock API token in every namespace (or the CRI plugin's `registry.configs` auth on
   every node). Pulls are attributed to the token's owner; the secret has to be distributed and rotated.
2. **Anonymous pull for the node networks only** (recommended for mirror setups):

   ```sh
   YARDLOCK_OCI_ANONYMOUS_PULL_CIDRS=10.20.0.0/19,10.20.32.0/19   # node subnets; Helm config.oci.anonymousPullCIDRs
   YARDLOCK_OCI_ANONYMOUS_PULL_FEEDS=prod                         # Helm config.oci.anonymousPullFeeds
   ```

   A client from those networks that sends no credentials gets a pull token for repositories of the listed feeds,
   valid only from the network it was issued to (5 minutes). Everyone else still authenticates, and so does a node
   client that sends credentials. Pulls appear in `yardlock where-used` as `anonymous:<cidr>`.
3. `YARDLOCK_OCI_ANONYMOUS_PULL=true`: anonymous from anywhere (optionally limited by
   `YARDLOCK_OCI_ANONYMOUS_PULL_FEEDS`); only for a gateway nothing but the cluster can reach.

What option 2 trusts, and how to keep it true:

- **The client address.** It is the TCP peer, or, when the peer is in `YARDLOCK_TRUSTED_PROXIES`, the right-most
  `X-Forwarded-For` hop that is not a trusted proxy. A request carrying `X-Forwarded-For`, `Forwarded` or
  `X-Real-IP` from any other peer is never anonymous, and a trusted proxy may not overlap the anonymous CIDRs
  (refused at start), so the proxy's own address never qualifies.
- **No source NAT in front of the gateway.** A load balancer or `kube-proxy` that rewrites client addresses to a node
  address (a `LoadBalancer`/`NodePort` Service with `externalTrafficPolicy: Cluster`, an NLB in instance mode without
  client IP preservation) makes every outside client look like a node. Use `externalTrafficPolicy: Local`, IP target
  mode, or an L7 ingress listed in `YARDLOCK_TRUSTED_PROXIES` that appends `X-Forwarded-For`.
- **Your proxies append, not trust, `X-Forwarded-For`.** An ingress that passes a client-supplied header through
  unchanged lets an outsider claim a node address.
- **Who else is in the network.** With the AWS VPC CNI (and other flat pod networks) pods take addresses from the node
  subnets, so every pod can pull anonymously too. Limit `YARDLOCK_OCI_ANONYMOUS_PULL_FEEDS` to the feed nodes need, or
  give pods their own subnets (custom networking) and list only the node ones.

Anonymous pulls only read what a feed already serves; they never file requests or approve anything.

**Admission policy.** With Kyverno (or Gatekeeper), reject what does not come from Yardlock:

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: images-from-yardlock
spec:
  validationFailureAction: Enforce
  rules:
    - name: prod-feed-only
      match:
        any:
          - resources:
              kinds: [Pod]
              namespaceSelector:
                matchLabels: {env: prod}
      validate:
        message: "Images must come from the Yardlock prod feed and be pinned by digest."
        pattern:
          spec:
            =(initContainers):
              - image: "yardlock.example.com/prod/*@sha256:*"
            =(ephemeralContainers):
              - image: "yardlock.example.com/prod/*@sha256:*"
            containers:
              - image: "yardlock.example.com/prod/*@sha256:*"
```

- Match feeds to environments: prod namespaces accept only the `prod` feed, so a version approved for `sandbox`
  cannot run there.
- To migrate gradually, a Kyverno `mutate` rule can rewrite `docker.io/...` to `yardlock.example.com/prod/...` instead
  of rejecting.
- Verify signatures of your own images in the same place (Kyverno `verifyImages` or the Sigstore policy-controller).
- GitOps: restrict Argo CD `AppProject.spec.sourceRepos` (Helm) to Yardlock feed URLs.

## 4. CI

- Run builds on runners whose only route out is Yardlock. CI produces what ships, so this matters most.
- Fail builds whose lockfiles resolve elsewhere. For example, every `resolved` URL in `package-lock.json` must start with
  the Yardlock feed URL; `yardlock diff package-lock.json --feed prod` shows what is not approved yet.
- Pipelines authenticate with the CI job token and only ask: they may request, diff, explain (`why`) and read, never
  approve or promote (403). A request whose chain reaches a `require_protected_ref` feed (staging, prod) needs a
  protected ref; merge-request pipelines may request sandbox-only targets. The user who triggered the pipeline
  (`user_email` in the job token) is recorded as an origin requester and cannot approve any step of that request.

## Rollout

1. **Shadow mode.** Run feeds in shadow mode: everything is served, and what would have been blocked is recorded.
   `yardlock shadow-report` lists it ([runbook](runbooks/shadow-mode.md)).
2. **Seed the baseline.** `yardlock seed --repo ...` files what your repositories already use. A policy seed gate can
   auto-approve clean seed items in bulk ([checks and policy](checks.md)).
3. **Enforce per feed**, `sandbox` → `staging` → `prod`.
4. **Close the network**: CI first, then clusters, then laptops.
5. **Watch both sides.** Yardlock's blocked-pull statistics show what was refused. Firewall or gateway logs that show
   direct hits on public registries are someone going around the gateway.
