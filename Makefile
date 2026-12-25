.PHONY: help build run run-mail run-agent run-dashboard policy-test test test-all attacks demo demo-reset revocation-timing devagent devlogin vet fmt tidy up down logs health db-up clean jenkins-up jenkins-down

DATABASE_URL ?= postgres://tessera:tessera@localhost:5433/tessera?sslmode=disable
TESSERA_URL ?= http://localhost:8080
MAIL_URL ?= http://localhost:9001
TESSERA_ADMIN_TOKEN ?= dev-admin-token-change-me
TESSERA_INTROSPECTION_TOKEN ?= dev-introspection-token-change-me
AGENT_PORT ?= 3000
AGENT_URL ?= http://localhost:$(AGENT_PORT)
DASHBOARD_URL ?= http://localhost:3001
export TESSERA_URL MAIL_URL TESSERA_ADMIN_TOKEN TESSERA_INTROSPECTION_TOKEN AGENT_PORT AGENT_URL DASHBOARD_URL

help: ## Show targets
	@grep -E '^[a-z-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-10s %s\n", $$1, $$2}'

build: ## Build all binaries into ./bin
	go build -o bin/tessera ./tessera/cmd/tessera
	go build -o bin/mail ./mcp-servers/mail
	go build -o bin/agent ./agent
	go build -o bin/dashboard ./dashboard

run: db-up ## Run tessera locally against the Compose Postgres
	DATABASE_URL="$(DATABASE_URL)" go run ./tessera/cmd/tessera

run-mail: db-up ## Run the Mail MCP server locally (needs Tessera on :8080)
	DATABASE_URL="$(DATABASE_URL)" MAIL_SEED=true go run ./mcp-servers/mail

run-agent: ## Run the agent chat app locally on :3000 (uses GEMINI_API_KEY from the environment if set)
	go run ./agent

run-dashboard: db-up ## Run the dashboard locally on :3001
	DATABASE_URL="$(DATABASE_URL)" DASHBOARD_ADDR=:3001 go run ./dashboard

devagent: ## Register a demo agent (once) and log in with private_key_jwt
	go run ./tessera/cmd/devagent

devlogin: ## Log a user in through the browser (auth code + PKCE) and print the token
	go run ./tessera/cmd/devlogin

test: ## Run unit tests (database tests are skipped)
	go test -race ./...

test-all: db-up ## Run all tests, including database tests, against the Compose Postgres
	TEST_DATABASE_URL="$(DATABASE_URL)" go test -race -count=1 ./...

attacks: ## Run the attack suite and the agent E2E against the running stack (make up first)
	go test -tags attacks -count=1 -v ./tests/attacks/... ./agent/... 2>&1 | grep -E '^(=== RUN|--- |PASS|FAIL|ok)|ATTACK'

policy-test: ## Run the Rego policy tests (opa test) and check formatting
	go tool opa test -v policies/
	go tool opa fmt --fail --list policies/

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
	@curl -fsS localhost:9001/healthz && curl -fsS localhost:9001/readyz
	@curl -fsS localhost:$(AGENT_PORT)/healthz && echo " agent"
	@curl -fsS localhost:3001/healthz && echo " dashboard"

demo: ## Rehearse the four demo moments against the running stack (agent + dashboard)
	go test -tags demo -count=1 -v ./tests/demo/ 2>&1 | grep -vE '^=== '

demo-reset: ## Dev only: unread mail again, carol reinstated, consents cleared, fresh agent identity
	docker compose exec -T postgres psql -q -U tessera -d tessera -c "UPDATE users SET offboarded_at = NULL WHERE id = 'usr_carol'; DELETE FROM consents WHERE client_id = 'agent-app'; DELETE FROM mail.emails;"
	docker compose rm -sf agent
	docker volume rm -f tessera-agentid_agentdata
	docker compose restart mail
	docker compose up -d --wait agent

revocation-timing: ## Measure revocation propagation to the Mail server (p50/p95 over 100 runs)
	REVOCATION_TIMING=1 go test -tags attacks -count=1 -run TestRevocationTiming -v ./tests/attacks/ 2>&1 | grep -E 'revocation|--- |ok|FAIL'

db-up: ## Start only Postgres
	docker compose up -d --wait postgres

clean: ## Remove build output
	rm -rf bin

jenkins-up: ## Start a local Jenkins on :8090 that runs the Jenkinsfile (admin / admin)
	docker compose -f deploy/jenkins/docker-compose.yml up --build -d
	@echo "Jenkins: http://localhost:8090 (builds the committed main branch)"

jenkins-down: ## Stop the local Jenkins (keeps its data; add -v to wipe it)
	docker compose -f deploy/jenkins/docker-compose.yml down
