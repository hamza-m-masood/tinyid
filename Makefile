.PHONY: build run rp test tidy

build:
	go build -o bin/ ./cmd/...

run:
	go run ./cmd/goidc -config config.yaml

rp:
	go run ./cmd/goidc-rp

test:
	go test ./...

tidy:
	go mod tidy
