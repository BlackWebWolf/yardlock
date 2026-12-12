# syntax=docker/dockerfile:1.7
# Client tools for the local smoke test. The image trusts no public CA: only the local Caddy root mounted at
# /run/yardlock-ca/ca.crt, so every fetch has to go through Yardlock.
# Same version and key as hack/tools.env (make verify-tools checks they match). A bad signature or a rotated key fails the build.
FROM node:22-alpine@sha256:4e5e4d771c83a7427bf92fa7706b43a3bb0e0374ff2583319a4af2e46e05e694 AS terraform
ARG TARGETARCH
ARG TERRAFORM_VERSION=1.14.6
ARG HASHICORP_GPG_FINGERPRINT=C874011F0AB405110D02105534365D9472D7468F
RUN set -eu; \
    apk add --no-cache gnupg >/dev/null; \
    base="https://releases.hashicorp.com/terraform/${TERRAFORM_VERSION}"; \
    zip="terraform_${TERRAFORM_VERSION}_linux_${TARGETARCH}.zip"; \
    cd /tmp; \
    for f in "${zip}" "terraform_${TERRAFORM_VERSION}_SHA256SUMS" "terraform_${TERRAFORM_VERSION}_SHA256SUMS.sig"; do wget -q "${base}/${f}"; done; \
    wget -q -O hashicorp.asc https://www.hashicorp.com/.well-known/pgp-key.txt; \
    export GNUPGHOME=/tmp/gnupg; mkdir -m 700 "$GNUPGHOME"; \
    gpg --batch --import hashicorp.asc 2>/dev/null; \
    gpg --batch --with-colons --fingerprint | awk -F: '/^fpr:/ {print $10}' | grep -qx "${HASHICORP_GPG_FINGERPRINT}"; \
    gpg --batch --status-fd 1 --verify "terraform_${TERRAFORM_VERSION}_SHA256SUMS.sig" "terraform_${TERRAFORM_VERSION}_SHA256SUMS" 2>/dev/null \
      | grep -Eq "^\[GNUPG:\] VALIDSIG .* ${HASHICORP_GPG_FINGERPRINT}\$"; \
    grep " ${zip}\$" "terraform_${TERRAFORM_VERSION}_SHA256SUMS" | sha256sum -c -; \
    unzip -q "${zip}" terraform -d /out; \
    chmod 0555 /out/terraform

# Same version and sha256 values as hack/tools.env (make verify-tools checks they match); the download is also checked
# against the release's published .sha256sum.
FROM node:22-alpine@sha256:4e5e4d771c83a7427bf92fa7706b43a3bb0e0374ff2583319a4af2e46e05e694 AS helm
ARG TARGETARCH
ARG HELM_VERSION=4.3.3
ARG HELM_SHA256_AMD64=6cdf79e68da335e67f615c89c9ff090ff4733dbfef5ee8fd5f93ffbdd7460656
ARG HELM_SHA256_ARM64=4df87b2eb63600185b960efb3eb16524e4cc50a0165555943639fae4ca462637
RUN set -eu; \
    case "${TARGETARCH}" in amd64) want="${HELM_SHA256_AMD64}" ;; arm64) want="${HELM_SHA256_ARM64}" ;; *) echo "no helm pin for ${TARGETARCH}" >&2; exit 1 ;; esac; \
    tgz="helm-v${HELM_VERSION}-linux-${TARGETARCH}.tar.gz"; \
    cd /tmp; \
    wget -q "https://get.helm.sh/${tgz}" "https://get.helm.sh/${tgz}.sha256sum"; \
    [ "$(cut -d' ' -f1 "${tgz}.sha256sum")" = "${want}" ]; \
    echo "${want}  ${tgz}" | sha256sum -c -; \
    mkdir /out; tar -xzf "${tgz}" -C /tmp "linux-${TARGETARCH}/helm"; \
    install -m 0555 "linux-${TARGETARCH}/helm" /out/helm

FROM gcr.io/go-containerregistry/crane:v0.22.1@sha256:1f968817b95790bed063f71175aa6b8ff879fa17064020415f3e18bb6e6a36e1 AS crane

FROM golang:1.26.12-alpine@sha256:d8fb4fff81351d1107e8cf6e1e542e556dcb78bb55e70631c65813e4a4e685dd AS golang

FROM node:22-alpine@sha256:4e5e4d771c83a7427bf92fa7706b43a3bb0e0374ff2583319a4af2e46e05e694
COPY --from=terraform /out/terraform /usr/local/bin/terraform
COPY --from=crane /ko-app/crane /usr/local/bin/crane
COPY --from=helm /out/helm /usr/local/bin/helm
COPY --from=golang /usr/local/go /usr/local/go
RUN rm -rf /etc/ssl/certs/* /etc/ssl/cert.pem /usr/share/ca-certificates
ENV PATH=/usr/local/go/bin:$PATH \
    SSL_CERT_FILE=/run/yardlock-ca/ca.crt \
    SSL_CERT_DIR=/run/yardlock-ca \
    NODE_OPTIONS=--use-openssl-ca \
    npm_config_cafile=/run/yardlock-ca/ca.crt \
    npm_config_update_notifier=false \
    npm_config_fund=false \
    npm_config_audit=false \
    CHECKPOINT_DISABLE=1 \
    HOME=/home/node
USER node
WORKDIR /home/node
CMD ["tail", "-f", "/dev/null"]
