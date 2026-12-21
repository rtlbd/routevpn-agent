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

# The files of a release (dist/, the GitHub release, the release-files
# image), each listed in SHA256SUMS. The awg engine (amneziawg-go) is built
# from the pinned tag and commit (test/awg/pins.sh) exactly as
# deploy/engine.lock records it; install.sh --engine awg installs it only
# when its sha256 equals both SHA256SUMS and engine.lock.
AWG_DEPLOY_FILES := routevpn-awg@.service routevpn-netbase.service routevpn-awg-helper.sh routevpn-awg.tmpfiles.conf
RELEASE_FILES := routevpn-agent-linux-amd64 routevpn-agent-linux-arm64 install.sh routevpn-agent.service \
	amneziawg-go-linux-amd64 amneziawg-go-linux-arm64 $(AWG_DEPLOY_FILES)
# Where the engine is built (a fresh directory each time).
ENGINE_BUILD := dist/.engine-build

.PHONY: print-release-files
print-release-files: ## Print the release's file names (the release workflow reads them)
	@echo $(RELEASE_FILES)

.PHONY: dist
dist: ## Build the release files (Agent and engine for linux/amd64 and linux/arm64, installer, units) and SHA256SUMS in dist/
	mkdir -p dist
	for arch in amd64 arm64; do \
	  CGO_ENABLED=0 GOOS=linux GOARCH=$$arch $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o dist/routevpn-agent-linux-$$arch ./cmd/routevpn-agent || exit 1; \
	done
	test/awg/build-engine.sh $(ENGINE_BUILD) amd64 arm64
	mv $(ENGINE_BUILD)/amneziawg-go-linux-amd64 $(ENGINE_BUILD)/amneziawg-go-linux-arm64 dist/
	rm -r -- $(ENGINE_BUILD)
	cp deploy/install.sh deploy/routevpn-agent.service $(addprefix deploy/,$(AWG_DEPLOY_FILES)) dist/
	cd dist && sha256sum $(RELEASE_FILES) > SHA256SUMS
	$(MAKE) --no-print-directory engine-check

# The engine binaries in dist/ must be the build deploy/engine.lock pins
# (S1, S2), and the lock must name the source test/awg/pins.sh builds.
.PHONY: engine-check
engine-check: ## Check dist/'s amneziawg-go against deploy/engine.lock and test/awg/pins.sh
	@set -e; . test/awg/pins.sh; lock=deploy/engine.lock; \
	  val() { v=$$(sed -n "s/^$$1=//p" "$$lock"); [ -n "$$v" ] || { echo "engine-check: no $$1 in $$lock" >&2; exit 1; }; echo "$$v"; }; \
	  [ "$$(val AWG_ENGINE_TAG)" = "$$AWG_GO_TAG" ] && [ "$$(val AWG_ENGINE_COMMIT)" = "$$AWG_GO_COMMIT" ] && [ "$$(val AWG_ENGINE_GO)" = "$$AWG_GO_TOOLCHAIN" ] || \
	    { echo "engine-check: $$lock and test/awg/pins.sh name different sources" >&2; exit 1; }; \
	  for arch in amd64 arm64; do \
	    got=$$(sha256sum < dist/amneziawg-go-linux-$$arch | cut -d' ' -f1); want=$$(val AWG_ENGINE_SHA256_$$arch); \
	    [ "$$got" = "$$want" ] || { echo "engine-check: dist/amneziawg-go-linux-$$arch is $$got, $$lock pins $$want" >&2; exit 1; }; \
	  done; \
	  echo "engine-check: amneziawg-go $$AWG_GO_TAG for amd64 and arm64 matches $$lock"

.PHONY: engine-repro
engine-repro: ## Build amneziawg-go twice (another path, empty build cache), compare, and check it against deploy/engine.lock
	mkdir -p dist
	AWG_REPRO=1 test/awg/build-engine.sh $(ENGINE_BUILD) amd64 arm64
	mv $(ENGINE_BUILD)/amneziawg-go-linux-amd64 $(ENGINE_BUILD)/amneziawg-go-linux-arm64 dist/
	rm -r -- $(ENGINE_BUILD)
	$(MAKE) --no-print-directory engine-check

.PHONY: vuln-engine
vuln-engine: ## govulncheck -mode=binary on dist/'s amneziawg-go (after make dist or engine-repro)
	for arch in amd64 arm64; do \
	  $(GO) run golang.org/x/vuln/cmd/govulncheck@v1.10.0 -mode=binary dist/amneziawg-go-linux-$$arch || exit 1; \
	done

# The release-files image (deploy/release-image.Dockerfile) for both
# platforms, from dist/ after `make dist`, tagged RELEASE_IMAGE:TAG-<arch>.
# Each is checked: exactly the release files (RELEASE_FILES), SHA256SUMS
# and VERSION, every file matching SHA256SUMS. The release workflow pushes the images; CI only builds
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
	  have=$$(ls -A "$$check" | LC_ALL=C sort | tr '\n' ' '); \
	  want=$$(printf '%s\n' $(RELEASE_FILES) SHA256SUMS VERSION | LC_ALL=C sort | tr '\n' ' '); \
	  rm -r -- "$$check"; \
	  [ "$$have" = "$$want" ] || { echo "release-image: the $$arch image holds [$$have], want [$$want]" >&2; exit 1; }; \
	done; \
	echo "release-image: $(RELEASE_IMAGE):$(TAG)-amd64 and -arm64 hold the release files"

.PHONY: test
test: ## Unit tests with the race detector
	$(GO) test -race -count=1 ./...

.PHONY: test-xui
test-xui: ## Integration tests against a real 3x-ui v3.12.0 (needs Docker; docs/testing.md)
	./test/xui/run.sh

.PHONY: test-awg
test-awg: ## The Phase 1 gate on the pinned amneziawg-go in containers (needs Docker; docs/testing.md)
	./test/awg/run.sh

.PHONY: test-e2e
test-e2e: ## End-to-end test with a running Core stack, 3x-ui and an AmneziaWG client (docs/testing.md)
	./test/e2e/run.sh

.PHONY: fmt
fmt: ## Format code
	gofmt -w cmd internal test deploy

.PHONY: fmt-check
fmt-check: ## Fail if code is not formatted
	@out=$$(gofmt -l cmd internal test api deploy); if [ -n "$$out" ]; then echo "not formatted:"; echo "$$out"; exit 1; fi

.PHONY: vet
vet: ## go vet (including the xui and awg integration tags)
	$(GO) vet ./...
	$(GO) vet -tags xui ./...
	$(GO) vet -tags awg ./...

.PHONY: staticcheck
staticcheck: ## staticcheck (including the xui and awg integration tags)
	$(GO) run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./...
	$(GO) run honnef.co/go/tools/cmd/staticcheck@v0.8.2 -tags xui ./...
	$(GO) run honnef.co/go/tools/cmd/staticcheck@v0.8.2 -tags awg ./...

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
shellcheck: ## shellcheck the installer, the awg helper and the scripts
	docker run --rm -v "$$PWD:/m:ro" -w /m mirror.gcr.io/koalaman/shellcheck:v0.11.0 deploy/*.sh scripts/*.sh test/xui/*.sh test/e2e/*.sh test/awg/*.sh
