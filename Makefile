.PHONY: build run rp vet test tidy dev-secrets

build:
	go build -o bin/ ./cmd/...

run:
	go run ./cmd/goidc -config config.yaml

rp:
	go run ./cmd/goidc-rp

vet:
	go vet ./...

test: vet dev-secrets
	go test ./...

tidy:
	go mod tidy

dev-secrets:
	@echo dev-orchestration-secret > dev-orchestration-secret
	@echo "wrote ./dev-orchestration-secret"
