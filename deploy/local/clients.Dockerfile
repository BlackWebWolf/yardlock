# syntax=docker/dockerfile:1.7
# Client tools for the local smoke test. The image trusts no public CA: only the local Caddy root mounted at
# /run/yardlock-ca/ca.crt, so every fetch has to go through Yardlock.
FROM hashicorp/terraform:1.14.9@sha256:1d10ec4073f4ddbdf34a28540a3b9250852ab500cb1c53f68c8bd17d82f474d8 AS terraform
FROM gcr.io/go-containerregistry/crane:v0.22.1@sha256:1f968817b95790bed063f71175aa6b8ff879fa17064020415f3e18bb6e6a36e1 AS crane

FROM node:22-alpine@sha256:4e5e4d771c83a7427bf92fa7706b43a3bb0e0374ff2583319a4af2e46e05e694
COPY --from=terraform /bin/terraform /usr/local/bin/terraform
COPY --from=crane /ko-app/crane /usr/local/bin/crane
RUN rm -rf /etc/ssl/certs/* /etc/ssl/cert.pem /usr/share/ca-certificates
ENV SSL_CERT_FILE=/run/yardlock-ca/ca.crt \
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
