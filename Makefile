VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

.PHONY: build test test-integration lint licenses fmt tidy verify-tools release-local test-release-notes

build:
	go build -ldflags "-X main.version=$(VERSION)" -o bin/yardlock ./cmd/yardlock

# The CLI release archives of .github/workflows/release.yml, built into dist/ (replaced on every run). No attestation.
release-local: test-release-notes
	rm -rf dist
	sh hack/release-build.sh $(VERSION) dist

test-release-notes:
	sh hack/release-notes-test.sh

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

EKS_VALUES = -f deploy/helm/yardlock/examples/values-eks-example.yaml -f deploy/helm/yardlock/examples/values-vuln-db-egress.yaml
TEST_INSTALL_VALUES = $(EKS_VALUES) -f deploy/helm/yardlock/ci/test-install-values.yaml
# Defaults need a vuln-DB source; the chart refuses to render without one (asserted in helm-lint).
VULN_DB_UPDATE = --set vulnDbUpdate.enabled=true

helm-lint:
	helm lint deploy/helm/yardlock $(VULN_DB_UPDATE)
	helm lint deploy/helm/yardlock -f deploy/helm/yardlock/ci/full-values.yaml
	helm lint deploy/helm/yardlock -f deploy/helm/yardlock/ci/vuln-db-artifact-values.yaml
	helm lint deploy/helm/yardlock -f deploy/helm/yardlock/ci/checks-values.yaml $(VULN_DB_UPDATE)
	helm lint deploy/helm/yardlock $(EKS_VALUES)
	helm lint deploy/helm/yardlock $(TEST_INSTALL_VALUES)
	@! helm template yardlock deploy/helm/yardlock --set testIdentityProvider.enabled=true >/dev/null 2>&1 || \
		{ echo "helm-lint: testIdentityProvider rendered without environment: test" >&2; exit 1; }
	@helm template yardlock deploy/helm/yardlock 2>&1 | grep -q 'image.vulnDb.repository is empty' || \
		{ echo "helm-lint: defaults rendered without a vuln-DB source" >&2; exit 1; }

helm-template:
	helm template yardlock deploy/helm/yardlock $(VULN_DB_UPDATE)
	helm template yardlock deploy/helm/yardlock -f deploy/helm/yardlock/ci/full-values.yaml
	helm template yardlock deploy/helm/yardlock -f deploy/helm/yardlock/ci/vuln-db-artifact-values.yaml
	helm template yardlock deploy/helm/yardlock -f deploy/helm/yardlock/ci/checks-values.yaml $(VULN_DB_UPDATE)
	helm template yardlock deploy/helm/yardlock $(EKS_VALUES)
	helm template yardlock deploy/helm/yardlock $(TEST_INSTALL_VALUES)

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

.PHONY: try try-shell local-up local-shell local-down local-reset local-smoke local-logs local-anchor

# Local stack in Docker: docs/runbooks/local.md.
LOCAL_DC = deploy/local/lib.sh

# Quickest look: released images (nothing is built) and the lite check set (no vulnerability databases).
try:
	YARDLOCK_LOCAL_IMAGES=release YARDLOCK_LOCAL_PROFILE=try deploy/local/up.sh

# Full stack built from this checkout, every check (downloads about 2.2 GB of vulnerability databases once).
local-up:
	YARDLOCK_LOCAL_IMAGES=build YARDLOCK_LOCAL_PROFILE=$${YARDLOCK_LOCAL_PROFILE:-full} deploy/local/up.sh

try-shell local-shell:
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

.PHONY: e2e-remote e2e-remote-cleanup e2e-local-up e2e-local e2e-local-down

# Full e2e suite against a test install on any Kubernetes cluster: docs/testing.md#end-to-end-suite.
e2e-remote:
	@test -n "$(YARDLOCK_E2E_URL)" || { echo "usage: make e2e-remote YARDLOCK_E2E_URL=https://yardlock-test.example.com KUBECONFIG=..."; exit 2; }
	YARDLOCK_E2E_URL=$(YARDLOCK_E2E_URL) deploy/e2e/run.sh

e2e-remote-cleanup:
	@test -n "$(YARDLOCK_E2E_URL)" || { echo "usage: make e2e-remote-cleanup YARDLOCK_E2E_URL=..."; exit 2; }
	YARDLOCK_E2E_URL=$(YARDLOCK_E2E_URL) YARDLOCK_E2E_CLEANUP=1 deploy/e2e/run.sh

# The same suite against a separate local stack (port 9443), never the one of local-up.
e2e-local-up:
	deploy/e2e/local-stack.sh up

e2e-local:
	deploy/e2e/local-stack.sh test

e2e-local-down:
	deploy/e2e/local-stack.sh down
