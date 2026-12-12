#!/usr/bin/env bash
# First-boot host setup (cloud-init runcmd); safe to re-run. Installs pinned Tailscale and k3s,
# joins the tailnet, starts k3s. Secrets are read from SSM and never echoed.
set -euo pipefail
umask 077
exec >>/var/log/yardlock-host-setup.log 2>&1
echo "== $(date -u +%FT%TZ) host-setup start"

# shellcheck source=/dev/null
. /etc/yardlock/host.env
# shellcheck source=aws.sh
. /usr/local/lib/yardlock/aws.sh

install -d -m 0700 /run/yardlock
work=$(mktemp -d /run/yardlock/setup.XXXXXX)
trap 'rm -rf "$work"' EXIT

fetch_verified() { # url sha256 dest
  curl -fsSL --retry 5 -o "$3" "$1"
  echo "$2  $3" | sha256sum -c - >/dev/null || { echo "checksum mismatch for $1" >&2; exit 1; }
}

install_tailscale() {
  if [ -x /usr/local/bin/tailscale ] && [ "$(/usr/local/bin/tailscale version | head -1)" = "$TS_VERSION" ]; then
    return
  fi
  fetch_verified "https://pkgs.tailscale.com/stable/tailscale_${TS_VERSION}_${ARCH}.tgz" "$TS_SHA256" "$work/ts.tgz"
  tar -xzf "$work/ts.tgz" -C "$work"
  install -m 0755 "$work/tailscale_${TS_VERSION}_${ARCH}/tailscale" "$work/tailscale_${TS_VERSION}_${ARCH}/tailscaled" /usr/local/bin/
  cat >/etc/systemd/system/tailscaled.service <<'UNIT'
[Unit]
Description=Tailscale node agent
Wants=network-online.target
After=network-online.target

[Service]
ExecStart=/usr/local/bin/tailscaled --state=/var/lib/tailscale/tailscaled.state --socket=/run/tailscale/tailscaled.sock --port=41641
ExecStopPost=/usr/local/bin/tailscaled --cleanup
RuntimeDirectory=tailscale
StateDirectory=tailscale
Restart=on-failure

[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
  systemctl enable --now tailscaled
}

tailscale_up() {
  if tailscale status --json 2>/dev/null | python3 -c 'import json,sys; sys.exit(json.load(sys.stdin)["BackendState"] != "Running")'; then
    return
  fi
  ssm_get "$TS_AUTHKEY_PARAM" >"$work/ts-authkey"
  # Tags come from the (tagged, pre-approved) auth key. No Tailscale SSH, no subnet routes, AWS DNS kept.
  tailscale up --auth-key="file:$work/ts-authkey" --hostname="$TS_HOSTNAME" \
    --ssh=false --accept-dns=false --accept-routes=false --advertise-exit-node=false
  rm -f "$work/ts-authkey"
}

disable_serve_funnel() {
  tailscale funnel reset
  tailscale serve reset
}

install_k3s() {
  local bin=k3s
  [ "$ARCH" = arm64 ] && bin=k3s-arm64
  if [ ! -x /usr/local/bin/k3s ] || ! /usr/local/bin/k3s --version | grep -qF "$K3S_VERSION"; then
    fetch_verified "https://github.com/k3s-io/k3s/releases/download/${K3S_VERSION//+/%2B}/${bin}" "$K3S_SHA256" "$work/k3s"
    install -m 0755 "$work/k3s" /usr/local/bin/k3s
    for l in kubectl crictl ctr; do ln -sf k3s "/usr/local/bin/$l"; done
  fi

  local node_ip ts_ip ts_fqdn
  node_ip=$(imds meta-data/local-ipv4)
  ts_ip=$(tailscale ip -4)
  ts_fqdn=$(tailscale status --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["Self"]["DNSName"].rstrip("."))')
  install -d -m 0755 /etc/rancher/k3s /var/lib/rancher/k3s/server/manifests
  cat >/etc/rancher/k3s/config.yaml <<CFG
write-kubeconfig-mode: "0600"
node-ip: ${node_ip}
advertise-address: ${node_ip}
tls-san:
  - ${ts_ip}
  - ${ts_fqdn}
  - ${TS_HOSTNAME}
secrets-encryption: true
CFG
  install -m 0600 /usr/local/lib/yardlock/yardlock-host.yaml /var/lib/rancher/k3s/server/manifests/yardlock-host.yaml
  # Pods resolve the node's MagicDNS name to Traefik, so the gateway reaches its own public URL (test IdP issuer)
  # and in-cluster e2e clients use the same URL and certificate as people do.
  cat >/var/lib/rancher/k3s/server/manifests/yardlock-coredns.yaml <<CM
apiVersion: v1
kind: ConfigMap
metadata:
  name: coredns-custom
  namespace: kube-system
data:
  yardlock.override: |
    rewrite stop {
      name exact ${ts_fqdn}. traefik.kube-system.svc.cluster.local.
      answer name traefik.kube-system.svc.cluster.local. ${ts_fqdn}.
    }
CM
  chmod 0600 /var/lib/rancher/k3s/server/manifests/yardlock-coredns.yaml

  cat >/etc/systemd/system/k3s.service <<'UNIT'
[Unit]
Description=k3s server
Wants=network-online.target tailscaled.service
After=network-online.target tailscaled.service

[Service]
Type=notify
ExecStart=/usr/local/bin/k3s server
KillMode=process
Delegate=yes
LimitNOFILE=1048576
LimitNPROC=infinity
LimitCORE=infinity
TasksMax=infinity
TimeoutStartSec=0
Restart=always
RestartSec=5s

[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
  systemctl enable --now k3s
  for _ in $(seq 1 60); do
    kubectl --kubeconfig /etc/rancher/k3s/k3s.yaml get nodes 2>/dev/null | grep -q ' Ready ' && return
    sleep 5
  done
  echo "k3s node not Ready after 5 minutes" >&2
  exit 1
}

install_tls_timer() {
  cat >/etc/systemd/system/yardlock-tls.service <<'UNIT'
[Unit]
Description=Refresh the Tailscale HTTPS certificate into the yardlock-tls Secret
After=k3s.service tailscaled.service

[Service]
Type=oneshot
ExecStart=/usr/local/lib/yardlock/tls-cert.sh
UNIT
  cat >/etc/systemd/system/yardlock-tls.timer <<'UNIT'
[Unit]
Description=Daily Tailscale certificate refresh

[Timer]
OnBootSec=5min
OnUnitActiveSec=1d
Persistent=true

[Install]
WantedBy=timers.target
UNIT
  systemctl daemon-reload
  systemctl enable --now yardlock-tls.timer
}

install_tailscale
tailscale_up
disable_serve_funnel
install_k3s
install_tls_timer
echo "== $(date -u +%FT%TZ) host-setup done; next: render-secrets.sh (docs/runbooks/private-test.md)"
