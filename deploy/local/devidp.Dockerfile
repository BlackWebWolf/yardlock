# syntax=docker/dockerfile:1.7
# Dev-only OIDC provider for deploy/local. Never pushed or released; the base images match the main Dockerfile.
FROM --platform=$BUILDPLATFORM golang:1.26-alpine@sha256:ecb67f987aa1a57794c91d19ade7ae0209f2f0f5496aaef9e6ae85ddf92d02ab AS build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/devidp cmd/devidp
COPY internal/devidp internal/devidp
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -tags devidp -trimpath -ldflags "-s -w" -o /out/devidp ./cmd/devidp

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/devidp /usr/local/bin/devidp
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/devidp"]
CMD ["serve"]
