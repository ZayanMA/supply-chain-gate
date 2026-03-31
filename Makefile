.PHONY: all build test clean dev demo-attack opa-test docker-build help

BINARY_GATE   := gate
BINARY_CTL    := gatectl
IMAGE_GATE    := ghcr.io/user/supply-chain-gate/gate
IMAGE_APP     := ghcr.io/user/supply-chain-gate/demo-app

all: build

## build: Build gate and gatectl binaries
build:
	CGO_ENABLED=1 go build -ldflags="-s -w" -o $(BINARY_GATE) ./cmd/gate/
	CGO_ENABLED=0 go build -ldflags="-s -w" -o $(BINARY_CTL)  ./cmd/gatectl/
	@echo "Built: $(BINARY_GATE) $(BINARY_CTL)"

## test: Run all Go tests
test:
	go test ./... -v -count=1 -race

## opa-test: Run OPA policy unit tests
opa-test:
	opa test policies/ -v --format pretty

## lint: Run golangci-lint
lint:
	golangci-lint run ./...

## dev: Start gate service locally with docker-compose
dev:
	docker compose -f deploy/docker-compose.yml up --build

## dev-down: Stop local dev environment
dev-down:
	docker compose -f deploy/docker-compose.yml down -v

## docker-build: Build gate Docker image
docker-build:
	docker build -t $(IMAGE_GATE):dev .

## demo-attack: Run the supply chain attack demonstration
demo-attack:
	@echo ""
	@echo "=== Supply Chain Attack Demo ==="
	@echo ""
	@bash scripts/demo-attack.sh

## demo-clean: Remove demo attack artifacts
demo-clean:
	docker rmi $(IMAGE_APP):evil 2>/dev/null || true

## verify: Verify an image using gatectl (usage: make verify IMAGE=ghcr.io/...)
verify:
	./$(BINARY_CTL) verify $(IMAGE) --env $(ENV)

## audit: Show recent gate decisions
audit:
	./$(BINARY_CTL) audit --last 20

## clean: Remove built binaries
clean:
	rm -f $(BINARY_GATE) $(BINARY_CTL)
	rm -f gate.db

## help: Show this help
help:
	@grep -E '^## ' Makefile | sed 's/## //'
