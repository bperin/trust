SKILLS_HOME ?= $(HOME)/.agents/skills
REQUIRED_SKILLS := \
  go-systems-programmer \
  go-security-expert \
  go-memory-oom-guard \
  go-code-review \
  golang-security \
  golang-testing \
  golang-code-style \
  golang-error-handling \
  golang-concurrency \
  golang-performance \
  wycheproof \
  implementing-digital-signatures-with-ed25519 \
  ethereum \
  build-web3

# go-hygiene ships as a compiled binary on GitHub releases (no source import).
GO_HYGIENE_VERSION ?= v0.6.0
GO_HYGIENE ?= bin/go-hygiene
GO_HYGIENE_OS := $(shell uname -s | tr 'A-Z' 'a-z')
GO_HYGIENE_ARCH := $(shell uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')
GO_HYGIENE_ASSET := go-hygiene_$(GO_HYGIENE_VERSION)_$(GO_HYGIENE_OS)_$(GO_HYGIENE_ARCH).tar.gz
GO_HYGIENE_URL := https://github.com/bperin/go-hygiene/releases/download/$(GO_HYGIENE_VERSION)/$(GO_HYGIENE_ASSET)

.PHONY: all build test vet fuzz property docs docs-serve check-skills help ensure-hygiene hygiene hygiene-jev

all: build

help:
	@echo "make all               Build all packages (default)"
	@echo "make build             Build all packages"
	@echo "make test              Run Go tests with race detector"
	@echo "make vet               Run go vet"
	@echo "make fuzz              Fuzz JWK/DID parsers (bounded)"
	@echo "make property          Run gopter property tests"
	@echo "make docs              Build the MkDocs docs site (site/)"
	@echo "make docs-serve        Serve the docs site at http://127.0.0.1:8000"
	@echo "make check-skills      Verify required skills exist under SKILLS_HOME"
	@echo "make ensure-hygiene    Download pinned go-hygiene binary from GitHub releases"
	@echo "make hygiene           Run go-hygiene check (baseline findings; no --fail-solid)"
	@echo "make hygiene-jev       Run go-hygiene check with Gemini Decisions semantic triage (--jev)"

build:
	go build ./...

test:
	go test -race -timeout 20m ./...

vet:
	go vet ./...

fuzz:
	go test -fuzz=FuzzPublicFromJWK -fuzztime=20s ./identity/jwk/
	go test -fuzz=FuzzUnmarshalPrivate -fuzztime=20s ./identity/jwk/

property:
	go test -run 'TestProperty' -race ./crypto/ed25519/...

MKDOCS ?= mkdocs

docs:
	$(MKDOCS) build --strict

docs-serve:
	$(MKDOCS) serve

ensure-hygiene:
	@if [ ! -x "$(GO_HYGIENE)" ]; then \
		mkdir -p bin; \
		tmp="$$(mktemp -d)"; \
		curl -fsSL "$(GO_HYGIENE_URL)" | tar -xz -C "$$tmp" go-hygiene && \
		mv "$$tmp/go-hygiene" "$(GO_HYGIENE)" && \
		chmod +x "$(GO_HYGIENE)" && \
		rm -rf "$$tmp" && \
		echo "installed $(GO_HYGIENE) ($(GO_HYGIENE_VERSION))"; \
	fi

hygiene: ensure-hygiene
	$(GO_HYGIENE) check .

hygiene-jev: ensure-hygiene
	$(GO_HYGIENE) check --jev .

check-skills:
	@for skill in $(REQUIRED_SKILLS); do \
	  if [ ! -d "$(SKILLS_HOME)/$$skill" ]; then \
	    echo "missing skill: $(SKILLS_HOME)/$$skill"; \
	    exit 1; \
	  fi; \
	  echo "found $$skill"; \
	done

GOMARKDOC ?= gomarkdoc
API_PKGS := auth/users auth/httpauth authority delegation verification signature attestation commitment merkle

docs-api:
	@mkdir -p docs/api
	@for pkg in $(API_PKGS); do \
		$(GOMARKDOC) --output docs/api/$$(echo $$pkg | tr '/' '-').md github.com/bperin/trust/$$pkg || exit 1; \
	done
	@echo "generated docs/api/*.md"
