BINARY := suture
DIST_DIR := dist
GO ?= go
MODULE := github.com/git-johnson/suture

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

LDFLAGS := -s -w \
	-X $(MODULE)/internal/buildinfo.Version=$(VERSION) \
	-X $(MODULE)/internal/buildinfo.Commit=$(COMMIT) \
	-X $(MODULE)/internal/buildinfo.Date=$(DATE)

.PHONY: all build test vet clean release test-integration test-integration-debian test-integration-ubuntu

all: build

build:
	@mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(DIST_DIR)/$(BINARY) ./cmd/suture

test:
	$(GO) test -race -v ./...

vet:
	$(GO) vet ./...

release:
	@mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(DIST_DIR)/$(BINARY)-linux-amd64 ./cmd/suture
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(DIST_DIR)/$(BINARY)-linux-arm64 ./cmd/suture

test-integration: test-integration-debian test-integration-ubuntu

test-integration-debian:
	docker build -f Dockerfile.debian -t suture-test-debian .
	docker run --rm suture-test-debian

test-integration-ubuntu:
	docker build -f Dockerfile.ubuntu -t suture-test-ubuntu .
	docker run --rm suture-test-ubuntu

clean:
	rm -rf $(DIST_DIR)
