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

FROM --platform=$BUILDPLATFORM golang:1.26.12-alpine@sha256:d8fb4fff81351d1107e8cf6e1e542e556dcb78bb55e70631c65813e4a4e685dd AS build
ARG VERSION=dev
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/yardlock ./cmd/yardlock

# Download stage for the scanner variant (distroless has no shell or curl). Runs on the build platform and only
# fetches the TARGETARCH binaries. hack/fetch-tools.sh checks the sha256 pins in hack/tools.env and the upstream
# signatures (trivy: cosign bundle, osv-scanner: SLSA provenance, grype: cosign-signed checksums); the build fails if
# any check fails.
FROM --platform=$BUILDPLATFORM golang:1.26.12-alpine@sha256:d8fb4fff81351d1107e8cf6e1e542e556dcb78bb55e70631c65813e4a4e685dd AS scanner-tools
ARG TARGETARCH
COPY hack/ /hack/
RUN sh /hack/fetch-tools.sh "${TARGETARCH}" /out

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS scanner
COPY --from=build /out/yardlock /usr/local/bin/yardlock
COPY --from=web /src/web/dist /usr/local/share/yardlock/web
COPY --from=scanner-tools /out/trivy /out/osv-scanner /out/grype /usr/local/bin/
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/yardlock"]

# Dev OIDC provider for the local stack and throwaway test installs (chart testIdentityProvider); never part of
# the yardlock binary. Separate build: only cmd/devidp and internal/devidp, with the devidp tag.
FROM --platform=$BUILDPLATFORM golang:1.26.12-alpine@sha256:d8fb4fff81351d1107e8cf6e1e542e556dcb78bb55e70631c65813e4a4e685dd AS devidp-build
ARG VERSION=dev
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/devidp cmd/devidp
COPY internal/devidp internal/devidp
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -tags devidp -trimpath -ldflags "-s -w" -o /out/devidp ./cmd/devidp

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS devidp
COPY --from=devidp-build /out/devidp /usr/local/bin/devidp
USER 65532:65532
EXPOSE 9000
ENTRYPOINT ["/usr/local/bin/devidp"]
CMD ["serve"]

# Default target: gateway image (no scanners).
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS gateway
COPY --from=build /out/yardlock /usr/local/bin/yardlock
COPY --from=web /src/web/dist /usr/local/share/yardlock/web
USER 65532:65532
EXPOSE 8080 9090
ENTRYPOINT ["/usr/local/bin/yardlock"]
CMD ["serve"]
