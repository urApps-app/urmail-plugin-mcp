URMAILCTL ?= ../../urmail/bin/urmailctl
SIGNING_KEY ?= $(HOME)/.urmail/official-signing.key
STAGE_DIR := dist/stage

.PHONY: build bridge build-bridge build-bridge-all test pack clean

build:
	GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -o plugin.wasm .

bridge: build-bridge

build-bridge:
	@mkdir -p dist
	cd cmd/urmail-mcp-bridge && go build -o ../../dist/urmail-mcp-bridge .

build-bridge-all:
	@mkdir -p dist
	@set -e; VERSION="$$(jq -r .version manifest.json)"; \
	cd cmd/urmail-mcp-bridge && \
	for target in darwin/arm64 darwin/amd64 linux/arm64 linux/amd64 windows/amd64; do \
		os="$${target%/*}"; \
		arch="$${target#*/}"; \
		ext=""; \
		if [ "$${os}" = "windows" ]; then ext=".exe"; fi; \
		CGO_ENABLED=0 GOOS="$${os}" GOARCH="$${arch}" go build -trimpath \
			-ldflags="-s -w -X main.version=$${VERSION}" \
			-o "../../dist/urmail-mcp-bridge-$${os}-$${arch}$${ext}" .; \
	done

test:
	go test -race -v ./...
	GOOS=wasip1 GOARCH=wasm go vet ./...
	@if [ -d cmd/urmail-mcp-bridge ]; then (cd cmd/urmail-mcp-bridge && go test -race -v ./... && go vet ./...); fi

pack: build
	@rm -rf $(STAGE_DIR)
	@mkdir -p $(STAGE_DIR) dist
	cp plugin.wasm $(STAGE_DIR)/plugin.wasm
	cp manifest.json $(STAGE_DIR)/manifest.json
	cp -R ui $(STAGE_DIR)/ui
	cp -R i18n $(STAGE_DIR)/i18n
	cp -R assets $(STAGE_DIR)/assets
	$(URMAILCTL) plugin pack --dir $(STAGE_DIR) --out dist/urmail-mcp.urplug --key $(SIGNING_KEY)
	@rm -rf $(STAGE_DIR)

clean:
	rm -rf dist plugin.wasm
