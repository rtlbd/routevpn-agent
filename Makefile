# RouteVPN Agent. Run `make help` for targets.
GO          ?= go
BUF_VERSION ?= v1.75.0
VERSION     ?= 0.1.0
LDFLAGS     := -s -w -X main.version=$(VERSION)
CORE_DIR    ?= ../routevpn-core

.PHONY: help
help: ## Show targets
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-18s %s\n", $$1, $$2}'

.PHONY: build
build: ## Build bin/routevpn-agent (static)
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/routevpn-agent ./cmd/routevpn-agent

.PHONY: dist
dist: ## Build release binaries (linux/amd64, linux/arm64), the installer and SHA256SUMS in dist/
	mkdir -p dist
	for arch in amd64 arm64; do \
	  CGO_ENABLED=0 GOOS=linux GOARCH=$$arch $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o dist/routevpn-agent-linux-$$arch ./cmd/routevpn-agent || exit 1; \
	done
	cp deploy/install.sh deploy/routevpn-agent.service dist/
	cd dist && sha256sum routevpn-agent-linux-amd64 routevpn-agent-linux-arm64 install.sh routevpn-agent.service > SHA256SUMS

# The release-files image (deploy/release-image.Dockerfile) for both
# platforms, from dist/ after `make dist`, tagged RELEASE_IMAGE:TAG-<arch>.
# Each is checked: exactly the five release files and VERSION, every file
# matching SHA256SUMS. The release workflow pushes the images; CI only builds
# and checks them.
RELEASE_IMAGE ?= routevpn-agent-release
.PHONY: release-image
release-image: ## Build and check the release-files image from dist/ (TAG=vX.Y.Z, RELEASE_IMAGE)
	@[ -n "$(TAG)" ] || { echo "usage: make release-image TAG=vX.Y.Z [RELEASE_IMAGE=name]" >&2; exit 2; }
	printf '%s\n' "$(TAG)" > dist/VERSION
	@set -e; for arch in amd64 arm64; do \
	  docker build --platform "linux/$$arch" --provenance=false --sbom=false -t "$(RELEASE_IMAGE):$(TAG)-$$arch" -f deploy/release-image.Dockerfile dist/; \
	  check=$$(mktemp -d); \
	  cid=$$(docker create --platform "linux/$$arch" "$(RELEASE_IMAGE):$(TAG)-$$arch" /none); \
	  docker cp "$$cid:/agent-release/." "$$check/"; \
	  docker rm "$$cid" >/dev/null; \
	  (cd "$$check" && sha256sum -c --strict SHA256SUMS && [ "$$(cat VERSION)" = "$(TAG)" ]); \
	  n=$$(ls -A "$$check" | wc -l); \
	  rm -r -- "$$check"; \
	  [ "$$n" = 6 ] || { echo "release-image: $$n files in the $$arch image, want 6" >&2; exit 1; }; \
	done; \
	echo "release-image: $(RELEASE_IMAGE):$(TAG)-amd64 and -arm64 hold the release files"

.PHONY: test
test: ## Unit tests with the race detector
	$(GO) test -race -count=1 ./...

.PHONY: test-xui
test-xui: ## Integration tests against a real 3x-ui v3.12.0 (needs Docker; docs/testing.md)
	./test/xui/run.sh

.PHONY: test-e2e
test-e2e: ## End-to-end test with a running Core stack, 3x-ui and an AmneziaWG client (docs/testing.md)
	./test/e2e/run.sh

.PHONY: fmt
fmt: ## Format code
	gofmt -w cmd internal test

.PHONY: fmt-check
fmt-check: ## Fail if code is not formatted
	@out=$$(gofmt -l cmd internal test api); if [ -n "$$out" ]; then echo "not formatted:"; echo "$$out"; exit 1; fi

.PHONY: vet
vet: ## go vet (including the xui integration tag)
	$(GO) vet ./...
	$(GO) vet -tags xui ./...

.PHONY: staticcheck
staticcheck: ## staticcheck (including the xui integration tag)
	$(GO) run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./...
	$(GO) run honnef.co/go/tools/cmd/staticcheck@v0.8.2 -tags xui ./...

.PHONY: golangci-lint
golangci-lint: ## golangci-lint
	$(GO) run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0 run ./...

.PHONY: vuln
vuln: ## govulncheck
	$(GO) run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...

.PHONY: tidy-check
tidy-check: ## Fail if go.mod/go.sum are not tidy
	$(GO) mod tidy -diff

.PHONY: proto
proto: ## Regenerate api/gen from api/proto
	$(GO) run github.com/bufbuild/buf/cmd/buf@$(BUF_VERSION) lint
	$(GO) run github.com/bufbuild/buf/cmd/buf@$(BUF_VERSION) generate

.PHONY: proto-check
proto-check: proto ## Fail if the generated code is stale
	@git diff --exit-code -- api/gen || (echo "api/gen is stale: run make proto" && exit 1)

.PHONY: proto-sync-check
proto-sync-check: ## Fail if api/proto differs from the Core's copy (CORE_DIR=../routevpn-core)
	./scripts/check-proto-sync.sh $(CORE_DIR)

.PHONY: shellcheck
shellcheck: ## shellcheck the installer and scripts
	docker run --rm -v "$$PWD:/m:ro" -w /m mirror.gcr.io/koalaman/shellcheck:v0.11.0 deploy/*.sh scripts/*.sh test/xui/*.sh test/e2e/*.sh test/awg/*.sh
