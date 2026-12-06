.PHONY: help build run test test-all attacks devagent devlogin vet fmt tidy up down logs health db-up clean

DATABASE_URL ?= postgres://tessera:tessera@localhost:5433/tessera?sslmode=disable
TESSERA_URL ?= http://localhost:8080
TESSERA_ADMIN_TOKEN ?= dev-admin-token-change-me
TESSERA_INTROSPECTION_TOKEN ?= dev-introspection-token-change-me
export TESSERA_URL TESSERA_ADMIN_TOKEN TESSERA_INTROSPECTION_TOKEN

help: ## Show targets
	@grep -E '^[a-z-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-10s %s\n", $$1, $$2}'

build: ## Build the tessera binary into ./bin
	go build -o bin/tessera ./tessera/cmd/tessera

run: db-up ## Run tessera locally against the Compose Postgres
	DATABASE_URL="$(DATABASE_URL)" go run ./tessera/cmd/tessera

devagent: ## Register a demo agent (once) and log in with private_key_jwt
	go run ./tessera/cmd/devagent

devlogin: ## Log a user in through the browser (auth code + PKCE) and print the token
	go run ./tessera/cmd/devlogin

test: ## Run unit tests (database tests are skipped)
	go test -race ./...

test-all: db-up ## Run all tests, including database tests, against the Compose Postgres
	TEST_DATABASE_URL="$(DATABASE_URL)" go test -race -count=1 ./...

attacks: ## Run the attack suite against the running stack (make up first)
	go test -tags attacks -count=1 -v ./tests/attacks/... 2>&1 | grep -E '^(=== RUN|--- |PASS|FAIL|ok)|ATTACK'

vet: ## Run go vet
	go vet ./...

fmt: ## Format code
	gofmt -s -w .

tidy: ## Tidy go.mod/go.sum
	go mod tidy

up: ## Build and start the full stack
	docker compose up --build -d

down: ## Stop the stack
	docker compose down

logs: ## Follow stack logs
	docker compose logs -f

health: ## Probe /healthz and /readyz
	@curl -fsS localhost:8080/healthz && curl -fsS localhost:8080/readyz

db-up: ## Start only Postgres
	docker compose up -d --wait postgres

clean: ## Remove build output
	rm -rf bin
