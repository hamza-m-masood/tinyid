VERSION    ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT     ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
BUILD_DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS    := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.buildDate=$(BUILD_DATE)

.PHONY: build run rp vet test tidy dev-secrets docker

build:
	go build -trimpath -ldflags="$(LDFLAGS)" -o bin/ ./cmd/...

run:
	go run ./cmd/goidc -config config.yaml

rp:
	go run ./cmd/goidc-rp

vet:
	go vet ./...

test: vet dev-secrets
	go test -race ./...

tidy:
	go mod tidy

docker:
	docker build --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) --build-arg BUILD_DATE=$(BUILD_DATE) -t goidc:$(VERSION) .

dev-secrets:
	@echo dev-orchestration-secret > dev-orchestration-secret
	@echo "wrote ./dev-orchestration-secret"
