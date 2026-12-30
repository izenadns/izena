.DEFAULT_GOAL := help

GO_PACKAGES := ./api ./cmd/... ./internal/...
GO_SOURCE_DIRS := api cmd internal

BUILD_DATE ?= unknown
COMMIT ?= unknown
IMAGE_PLATFORMS ?= linux/amd64
VERSION ?= dev

BUILDINFO_PACKAGE := github.com/izenadns/izena/internal/buildinfo
BUILD_LDFLAGS := -X $(BUILDINFO_PACKAGE).version=$(VERSION) \
	-X $(BUILDINFO_PACKAGE).commit=$(COMMIT) \
	-X $(BUILDINFO_PACKAGE).buildDate=$(BUILD_DATE)

RELEASE_ARTIFACTS := \
	dist/izena_$(VERSION)_linux_amd64 \
	dist/izena_$(VERSION)_linux_amd64.sbom.json \
	dist/izena_$(VERSION)_linux_arm64 \
	dist/izena_$(VERSION)_linux_arm64.sbom.json
SHA256 := $(shell command -v sha256sum 2>/dev/null || printf 'shasum -a 256')

DEV_TUI ?= true
export DEV_TUI PDNS_VERSION DB_ENGINE TELEMETRY REPLICAS

.PHONY: help bootstrap generate generate-check
.PHONY: fmt fmt-backend fmt-frontend fmt-check fmt-check-backend fmt-check-frontend
.PHONY: lint lint-backend lint-frontend security security-backend security-frontend
.PHONY: module-check
.PHONY: test test-backend test-frontend test-dev test-integration test-e2e playwright-install
.PHONY: build build-web image prepare-connectors release-checksums
.PHONY: ci dev dev-api dev-web dev-seed

help: ## Show the canonical repository commands.
	@awk 'BEGIN {FS = ":.*## "; print "Izena development commands:"} /^[a-zA-Z0-9_-]+:.*## / {printf "  %-18s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

bootstrap: ## Check toolchains and install locked frontend dependencies.
	@go_version="$$(go env GOVERSION)"; \
	test "$$go_version" = go1.27.5 || { echo "Go 1.27.5 is required (found $$go_version)" >&2; exit 1; }
	@node -e 'const expected = require("./web/package.json").engines.node; if (process.versions.node !== expected) { console.error(`Node.js $${expected} is required (found $${process.versions.node})`); process.exit(1) }'
	@pnpm_version="$$(pnpm --version)"; test "$$pnpm_version" = 12.18.0 || { echo "pnpm 12.18.0 is required (found $$pnpm_version)" >&2; exit 1; }
	@pnpm --dir web install --frozen-lockfile

generate: ## Regenerate committed API types.
	@go tool oapi-codegen --config api/oapi-codegen.yaml api/openapi.yaml
	@pnpm --dir web exec orval
	@gofmt -w internal/api/openapi.gen.go

generate-check: ## Regenerate sources and fail when committed output is stale.
	@$(MAKE) generate
	@git diff --exit-code HEAD -- api/openapi.yaml api/oapi-codegen.yaml internal/api web/src/lib/api/openapi.gen
	@untracked="$$(git ls-files --others --exclude-standard -- web/src/lib/api/openapi.gen)" || exit $$?; \
	test -z "$$untracked" || { printf 'Untracked generated files:\n%s\n' "$$untracked" >&2; exit 1; }

fmt: fmt-backend fmt-frontend ## Format Go and frontend source files.

fmt-backend: ## Format Go source files.
	@go tool goimports -w $(GO_SOURCE_DIRS)

fmt-frontend: ## Format frontend source files.
	@pnpm --dir web format

fmt-check: fmt-check-backend fmt-check-frontend ## Fail when Go or frontend source is not formatted.

fmt-check-backend: ## Fail when Go source is not formatted.
	@unformatted="$$(go tool goimports -l $(GO_SOURCE_DIRS))" || exit $$?; \
	test -z "$$unformatted" || { printf 'Run make fmt-backend for:\n%s\n' "$$unformatted" >&2; exit 1; }

fmt-check-frontend: ## Fail when frontend source is not formatted.
	@pnpm --dir web format:check

lint: lint-backend lint-frontend ## Run the configured backend and frontend linters.

lint-backend: ## Run the configured Go linters.
	@go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0 config verify
	@go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0 run $(GO_PACKAGES)

lint-frontend: ## Run frontend lint and type checks.
	@pnpm --dir web lint

security: security-backend security-frontend ## Scan application and development dependencies for known vulnerabilities.

security-backend: ## Scan Go application and development dependencies.
	@go run github.com/google/osv-scanner/v2/cmd/osv-scanner@v2.7.1 scan source \
		--config osv-scanner.toml --no-call-analysis=go --lockfile go.mod

security-frontend: ## Scan frontend dependencies for known vulnerabilities.
	@pnpm --dir web audit --audit-level=high

module-check: ## Check standalone module dependencies.
	@GOWORK=off go mod tidy -diff

test: test-backend test-frontend test-dev ## Run infrastructure-free unit tests.

test-backend: ## Run Go unit tests with the race detector.
	@go test -race $(GO_PACKAGES)

test-frontend: ## Run frontend unit tests.
	@pnpm --dir web test

test-dev: ## Run development script tests.
	@python3 -B -m unittest discover -s dev/session -p '*_test.py'

test-integration: ## Run integration tests against PostgreSQL or SQLite (DB_ENGINE).
	@sh dev/test-integration.sh

test-e2e: ## Run browser interaction tests with stubbed API responses.
	@pnpm --dir web test:e2e

playwright-install: ## Install the Chromium browser used by browser E2E tests.
	@pnpm --dir web exec playwright install chromium

build: bin/izena.sha256 ## Build the production Go binary and its checksum.

bin/izena: prepare-connectors build-web
	@mkdir -p bin
	@CGO_ENABLED=0 go build -ldflags "$(BUILD_LDFLAGS)" -o "$@" ./cmd/izena

release-checksums: $(addsuffix .sha256,$(RELEASE_ARTIFACTS)) ## Write checksums for the versioned binaries and SBOMs.

%.sha256: %
	@cd "$(@D)" && checksum="$$($(SHA256) -- "$(<F)")" && printf '%s\n' "$$checksum" > "$(@F)"

prepare-connectors: ## Fetch, verify, and stage the connector release artifacts.
	@set -eu; \
	mkdir -p connectors; \
	cd connectors; \
	bundle=../internal/connector/assets/build; \
	mkdir -p "$$bundle"; \
	wanted=; temp=; \
	trap 'if [ -n "$$temp" ]; then rm -f "$$temp"; fi' EXIT; \
	verify() { printf '%s  %s\n' "$$checksum" "$$1" | $(SHA256) -c -; }; \
	stage() { \
		if cmp -s "$$1" "$$2"; then return; fi; \
		temp="$$(mktemp "$$2.XXXXXX")"; \
		cp "$$1" "$$temp"; \
		chmod 0644 "$$temp"; \
		mv -f "$$temp" "$$2"; \
		temp=; \
	}; \
	while read -r repository version checksum extra || [ -n "$$repository" ]; do \
		case "$$repository" in ''|\#*) continue ;; esac; \
		if [ -n "$$extra" ] || ! printf '%s %s %s\n' "$$repository" "$$version" "$$checksum" | \
			grep -Eq '^[[:alnum:]][[:alnum:]-]*/[[:alnum:]][[:alnum:]_.-]* v[0-9]+\.[0-9]+\.[0-9]+([+-][0-9A-Za-z.+-]+)? [0-9a-f]{64}$$'; then \
			printf 'Invalid connector manifest row for %s\n' "$$repository" >&2; exit 1; \
		fi; \
		artifact="$$(basename "$$repository").wasm"; \
		case " $$wanted " in *" $$artifact "*) printf 'Duplicate connector artifact: %s\n' "$$artifact" >&2; exit 1 ;; esac; \
		wanted="$$wanted $$artifact"; \
		if [ ! -f "$$artifact" ] || ! verify "$$artifact" >/dev/null 2>&1; then \
			temp="$$(mktemp "$$artifact.XXXXXX")"; \
			curl --fail --silent --show-error --location --retry 3 --connect-timeout 10 --max-time 120 \
				--output "$$temp" "https://github.com/$$repository/releases/download/$$version/$$artifact"; \
			verify "$$temp"; \
			chmod 0644 "$$temp"; \
			mv -f "$$temp" "$$artifact"; \
			temp=; \
		fi; \
		stage "$$artifact" "$$bundle/$$artifact"; \
	done < ../connectors.tsv; \
	test -n "$$wanted" || { printf 'No connectors in connectors.tsv\n' >&2; exit 1; }; \
	for file in *.wasm .*.wasm .wasm "$$bundle"/*.wasm "$$bundle"/.*.wasm "$$bundle"/.wasm; do \
		artifact="$$(basename "$$file")"; \
		case " $$wanted " in *" $$artifact "*) ;; *) rm -f -- "$$file" ;; esac; \
	done

build-web: ## Build the static browser client.
	@pnpm --dir web build

image: ## Build the production container image.
	@docker buildx build --platform "$(IMAGE_PLATFORMS)" \
		--build-arg VERSION="$(VERSION)" --build-arg COMMIT="$(COMMIT)" \
		--build-arg BUILD_DATE="$(BUILD_DATE)" --load -t izena:$(VERSION) .

ci: fmt-check lint security module-check generate-check test test-e2e ## Run the repository checks currently available in CI.

dev: ## Start the development environment (REPLICAS=2 for multiple application instances).
	@./dev/session/start.sh

dev-api: ## Run the Go API with automatic rebuild and restart.
	@go tool air -c "$${IZENA_DEV_AIR_CONFIG:-dev/air.toml}"

dev-web: ## Run the browser client with Vite HMR.
	@pnpm --dir web dev --port "$${IZENA_WEB_PORT:-5173}" --strictPort

dev-seed: ## Populate the running development session with optional demo data.
	@python3 -B dev/session/seed.py
