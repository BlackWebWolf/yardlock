# syntax=docker/dockerfile:1
ARG GO_VERSION=1.26
ARG ALPINE=3.20
ARG BASE_IMAGE
ARG PINNED=gcr.io/distroless/static-debian12@sha256:6ec5aa99dc335666e79dc64e4a6c8b89c33a543a1967f5e46e4a0a2d1fd4d4f1

FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-alpine${ALPINE} AS build
ARG TARGETARCH
RUN go build \
    -o /out/app \
    ./cmd/app

FROM node:22 AS web
COPY web /web

FROM build AS test
RUN go test ./...

FROM ${BASE_IMAGE} AS unknown

FROM ${PINNED}
COPY --from=build /out/app /app
COPY --from=web /web/dist /dist

FROM scratch AS export
COPY --from=build /out/app /app

FROM ghcr.io/acme/tools:v1.2.3@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef AS tools
