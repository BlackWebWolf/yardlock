VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

.PHONY: build test test-integration lint licenses fmt tidy verify-tools

build:
	go build -ldflags "-X main.version=$(VERSION)" -o bin/yardlock ./cmd/yardlock

test:
	go test ./...
	go test -tags devidp ./internal/devidp/... ./cmd/devidp/...

COLIMA_SOCK := $(HOME)/.colima/default/docker.sock

test-integration:
ifeq ($(origin DOCKER_HOST)$(wildcard $(COLIMA_SOCK)),undefined$(COLIMA_SOCK))
	DOCKER_HOST=unix://$(COLIMA_SOCK) TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE=/var/run/docker.sock go test -tags integration ./...
else
	go test -tags integration ./...
endif

lint:
	go tool golangci-lint run --build-tags integration,devidp

# Denies copyleft (forbidden/restricted) and unclassified licences in binary and test deps; MPL-2.0 allowed.
# go-licenses types: Commons-Clause = forbidden; SSPL-1.0 and Elastic-2.0 = unknown; BUSL-1.1 is not recognised, so unknown.
licenses:
	GOFLAGS=-tags=integration go tool go-licenses check ./... --include_tests \
		--disallowed_types=forbidden,restricted,unknown --ignore github.com/BlackWebWolf/yardlock

# Re-runs the provenance checks for trivy, osv-scanner and terraform (cosign, slsa-verifier, gpg); containerised on macOS.
verify-tools:
	sh hack/verify-tools.sh

fmt:
	go tool golangci-lint fmt

tidy:
	go mod tidy

.PHONY: ui-install ui-build ui-test

ui-install:
	cd web && npm ci

ui-build: ui-install
	cd web && npm run lint && npm run typecheck && npm run build && npm run licenses

ui-test: ui-install
	cd web && npm test && npx playwright install chromium && npm run e2e

.PHONY: image image-scanner image-local helm-lint helm-template

IMAGE ?= yardlock
image:
	docker build --target gateway --build-arg VERSION=$(VERSION) -t $(IMAGE):$(VERSION) .

image-scanner:
	docker build --target scanner --build-arg VERSION=$(VERSION) -t $(IMAGE)-scanner:$(VERSION) .

# Builds gateway and scanner for linux/amd64 and linux/arm64 (Go cross-compiled, no emulation) and loads each
# into the local Docker as <name>:<version>-<arch>. Needs docker buildx.
image-local:
	@docker buildx version >/dev/null 2>&1 || { echo "image-local: docker buildx not found" >&2; exit 1; }
	@set -e; for arch in amd64 arm64; do \
		docker buildx build --platform linux/$$arch --target gateway --build-arg VERSION=$(VERSION) --load -t $(IMAGE):$(VERSION)-$$arch .; \
		docker buildx build --platform linux/$$arch --target scanner --build-arg VERSION=$(VERSION) --load -t $(IMAGE)-scanner:$(VERSION)-$$arch .; \
	done

helm-lint:
	helm lint deploy/helm/yardlock
	helm lint deploy/helm/yardlock -f deploy/helm/yardlock/ci/full-values.yaml
	helm lint deploy/helm/yardlock -f deploy/helm/yardlock/ci/vuln-db-artifact-values.yaml

helm-template:
	helm template yardlock deploy/helm/yardlock
	helm template yardlock deploy/helm/yardlock -f deploy/helm/yardlock/ci/full-values.yaml
	helm template yardlock deploy/helm/yardlock -f deploy/helm/yardlock/ci/vuln-db-artifact-values.yaml

.PHONY: govulncheck ci-local

GOVULNCHECK_VERSION ?= v1.10.0

govulncheck:
	go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) -tags integration ./...

# Local approximation of CI: unit + lint + licences, then whatever optional tooling is present.
# integration/e2e need Docker; e2e/scanners also need terraform, trivy, osv-scanner on PATH (tests skip otherwise).
ci-local: lint licenses test
	@if docker info >/dev/null 2>&1 || [ -S "$(COLIMA_SOCK)" ]; then $(MAKE) test-integration; else echo "ci-local: no Docker, skipping integration"; fi
	go test -tags "integration e2e scanners" ./internal/formats/... ./internal/scan/...
	$(MAKE) govulncheck

.PHONY: local-up local-shell local-down local-reset local-smoke local-logs local-anchor

# Local stack in Docker (colima): docs/runbooks/local.md.
LOCAL_DC = deploy/local/lib.sh

local-up:
	deploy/local/up.sh

local-shell:
	bash -c '. $(LOCAL_DC) && dc exec clients sh'

local-down:
	bash -c '. $(LOCAL_DC) && dc --profile tools down --remove-orphans'

local-reset:
	deploy/local/reset.sh

local-smoke:
	deploy/local/smoke.sh

local-logs:
	bash -c '. $(LOCAL_DC) && dc logs -f --tail=100'

local-anchor:
	bash -c '. $(LOCAL_DC) && dc run --rm audit audit anchor && dc run --rm audit audit verify --anchors'
