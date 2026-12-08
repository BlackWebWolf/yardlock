VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

.PHONY: build test test-integration lint fmt tidy

build:
	go build -ldflags "-X main.version=$(VERSION)" -o bin/yardlock ./cmd/yardlock

test:
	go test ./...

test-integration:
	go test -tags integration ./...

lint:
	go tool golangci-lint run

fmt:
	go tool golangci-lint fmt

tidy:
	go mod tidy
