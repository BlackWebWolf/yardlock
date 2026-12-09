# syntax=docker/dockerfile:1.7
# Every base image is pinned by digest (multi-arch index); bump tag and digest together.
# Go and Node stages run on the build platform; Go cross-compiles via GOOS/GOARCH, so no emulation is needed.

FROM --platform=$BUILDPLATFORM node:22-alpine@sha256:4e5e4d771c83a7427bf92fa7706b43a3bb0e0374ff2583319a4af2e46e05e694 AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --ignore-scripts
COPY web/ ./
COPY api/ /src/api/
RUN npm run build

FROM --platform=$BUILDPLATFORM golang:1.26-alpine@sha256:ecb67f987aa1a57794c91d19ade7ae0209f2f0f5496aaef9e6ae85ddf92d02ab AS build
ARG VERSION=dev
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/yardlock ./cmd/yardlock

# Download stage for the scanner variant (distroless has no shell or curl). Runs on the build platform and only
# fetches the TARGETARCH binaries, which are checksum-verified and never executed here.
FROM --platform=$BUILDPLATFORM golang:1.26-alpine@sha256:ecb67f987aa1a57794c91d19ade7ae0209f2f0f5496aaef9e6ae85ddf92d02ab AS scanner-tools
ARG TARGETARCH
ARG TRIVY_VERSION=0.77.0
ARG TRIVY_SHA256_AMD64=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
ARG TRIVY_SHA256_ARM64=fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595
ARG OSV_VERSION=2.7.1
ARG OSV_SHA256_AMD64=fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8
ARG OSV_SHA256_ARM64=983d22fbad9724514e3fcc6acc83b5fa64c5ffa6b0d9f510028f22c1b223ff81
RUN set -eu; \
    case "${TARGETARCH}" in \
      amd64) T=64bit; TS="${TRIVY_SHA256_AMD64}"; OS="${OSV_SHA256_AMD64}" ;; \
      arm64) T=ARM64; TS="${TRIVY_SHA256_ARM64}"; OS="${OSV_SHA256_ARM64}" ;; \
      *) echo "unsupported arch ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    mkdir /out; \
    wget -q -O /tmp/trivy.tgz "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-${T}.tar.gz"; \
    echo "${TS}  /tmp/trivy.tgz" | sha256sum -c -; \
    tar -xzf /tmp/trivy.tgz -C /out trivy; \
    wget -q -O /out/osv-scanner "https://github.com/google/osv-scanner/releases/download/v${OSV_VERSION}/osv-scanner_linux_${TARGETARCH}"; \
    echo "${OS}  /out/osv-scanner" | sha256sum -c -; \
    chmod 0555 /out/trivy /out/osv-scanner

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS scanner
COPY --from=build /out/yardlock /usr/local/bin/yardlock
COPY --from=web /src/web/dist /usr/local/share/yardlock/web
COPY --from=scanner-tools /out/trivy /out/osv-scanner /usr/local/bin/
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/yardlock"]

# Default target: gateway image (no scanners).
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS gateway
COPY --from=build /out/yardlock /usr/local/bin/yardlock
COPY --from=web /src/web/dist /usr/local/share/yardlock/web
USER 65532:65532
EXPOSE 8080 9090
ENTRYPOINT ["/usr/local/bin/yardlock"]
CMD ["serve"]
