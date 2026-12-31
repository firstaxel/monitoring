DOCKER ?= kiri
CLI_NAME ?= agent-undo

# Tool versions. Keep GOLANGCI_LINT_VERSION in sync with .github/workflows/ci.yaml.
GOLANGCI_LINT_VERSION := v2.14.0
GOLANGCI_LINT := go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)
BUF_VERSION := v1.50.0
BUF := go run github.com/bufbuild/buf/cmd/buf@$(BUF_VERSION)
GOOSE_VERSION := v3.29.0
GOOSE_BIN := go run github.com/pressly/goose/v3/cmd/goose@$(GOOSE_VERSION)
GOOSE := $(GOOSE_BIN) -dir pkg/db/migrations
GOOSE_POLICY := $(GOOSE_BIN) -dir pkg/db/policy/migrations
GOOSE_JOURNAL := $(GOOSE_BIN) -dir pkg/db/journal/migrations
# Takes database URLs from the environment, or from .env when unset there, as
# the application does.
LOAD_ENV := [ ! -f .env ] || { set -a; . ./.env; set +a; }
LOAD_DATABASE_URL := [ -n "$$DATABASE_URL" ] || { $(LOAD_ENV); };
LOAD_POLICY_DATABASE_URL := if [ -z "$$POLICY_DATABASE_URL" ]; then [ -n "$$DATABASE_URL" ] || { $(LOAD_ENV); }; POLICY_DATABASE_URL="$${POLICY_DATABASE_URL:-$$DATABASE_URL}"; fi;
LOAD_JOURNAL_DATABASE_URL := if [ -z "$$JOURNAL_DATABASE_URL" ]; then [ -n "$$DATABASE_URL" ] || { $(LOAD_ENV); }; JOURNAL_DATABASE_URL="$${JOURNAL_DATABASE_URL:-$$DATABASE_URL}"; fi;

.DEFAULT_GOAL := help

.PHONY: help
help: ## Show available targets
	@awk 'BEGIN { FS = ":.*## " } /^[a-zA-Z_-]+:.*## / { printf "  %-20s %s\n", $$1, $$2 }' $(MAKEFILE_LIST)

.PHONY: dev build build-server build-cli generate proto fix format lint test

dev: ## Run the application
	go run ./cmd/monitoring

build: build-server build-cli ## Compile server and CLI binaries to bin/

build-server: ## Compile the server binary to bin/monitoring
	go build -trimpath -o bin/monitoring ./cmd/monitoring

build-cli: ## Compile the CLI binary to bin/$(CLI_NAME)
	go build -trimpath -o bin/$(CLI_NAME) ./cmd/agent-undo

generate: proto ## Run code generation
	go generate ./...

proto: ## Lint and generate Protobuf / Connect-Go stubs
	$(BUF) lint
	$(BUF) generate

fix: ## Modernize code with go fix
	go fix ./...

format: ## Format code with gofmt and goimports
	$(GOLANGCI_LINT) fmt

lint: ## Run static analysis with golangci-lint
	$(GOLANGCI_LINT) run

test: ## Run tests with the race detector
	go test -race ./...

.PHONY: up down watch

up: ## Build and start the stack with Compose
	$(DOCKER) compose up -d --build

down: ## Stop the Compose stack
	$(DOCKER) compose down

watch: ## Run the stack with hot reload
	$(DOCKER) compose watch

.PHONY: db db-down

db: ## Start only PostgreSQL on localhost:5433
	$(DOCKER) compose up -d --wait postgres

db-down: ## Stop PostgreSQL
	$(DOCKER) compose stop postgres

.PHONY: migrate migrate-policy migrate-journal migrate-down migrate-policy-down migrate-journal-down migrate-new migrate-policy-new migrate-journal-new

migrate: migrate-policy migrate-journal ## Apply all migrations

migrate-policy: ## Apply policy_db migrations
	@$(LOAD_POLICY_DATABASE_URL) $(GOOSE_POLICY) postgres "$$POLICY_DATABASE_URL" up

migrate-journal: ## Apply journal_db migrations
	@$(LOAD_JOURNAL_DATABASE_URL) $(GOOSE_JOURNAL) postgres "$$JOURNAL_DATABASE_URL" up

migrate-down: migrate-policy-down migrate-journal-down ## Roll back the last migration in both databases

migrate-policy-down: ## Roll back the last policy_db migration
	@$(LOAD_POLICY_DATABASE_URL) $(GOOSE_POLICY) postgres "$$POLICY_DATABASE_URL" down

migrate-journal-down: ## Roll back the last journal_db migration
	@$(LOAD_JOURNAL_DATABASE_URL) $(GOOSE_JOURNAL) postgres "$$JOURNAL_DATABASE_URL" down

migrate-new: ## Create a migration (make migrate-new name=create_users)
	@test -n "$(name)" || { echo "usage: make migrate-new name=<migration_name>"; exit 1; }
	$(GOOSE) create $(name) sql

migrate-policy-new: ## Create a policy_db migration (make migrate-policy-new name=...)
	@test -n "$(name)" || { echo "usage: make migrate-policy-new name=<migration_name>"; exit 1; }
	$(GOOSE_POLICY) create $(name) sql

migrate-journal-new: ## Create a journal_db migration (make migrate-journal-new name=...)
	@test -n "$(name)" || { echo "usage: make migrate-journal-new name=<migration_name>"; exit 1; }
	$(GOOSE_JOURNAL) create $(name) sql
