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
GOOSE_AUTH := $(GOOSE_BIN) -dir pkg/db/auth/migrations
GOOSE_POLICY := $(GOOSE_BIN) -dir pkg/db/policy/migrations
GOOSE_JOURNAL := $(GOOSE_BIN) -dir pkg/db/journal/migrations
GOOSE_NOTIFICATION := $(GOOSE_BIN) -dir pkg/db/notification/migrations
GOOSE_BILLING := $(GOOSE_BIN) -dir pkg/db/billing/migrations
# Takes database URLs from the environment, or from .env when unset there, as
# the application does.
LOAD_ENV := [ ! -f .env ] || { set -a; . ./.env; set +a; }
LOAD_DATABASE_URL := [ -n "$$DATABASE_URL" ] || { $(LOAD_ENV); };
LOAD_AUTH_DATABASE_URL := if [ -z "$$AUTH_DATABASE_URL" ]; then [ -n "$$DATABASE_URL" ] || { $(LOAD_ENV); }; AUTH_DATABASE_URL="$${AUTH_DATABASE_URL:-$$DATABASE_URL}"; fi;
LOAD_POLICY_DATABASE_URL := if [ -z "$$POLICY_DATABASE_URL" ]; then [ -n "$$DATABASE_URL" ] || { $(LOAD_ENV); }; POLICY_DATABASE_URL="$${POLICY_DATABASE_URL:-$$DATABASE_URL}"; fi;
LOAD_JOURNAL_DATABASE_URL := if [ -z "$$JOURNAL_DATABASE_URL" ]; then [ -n "$$DATABASE_URL" ] || { $(LOAD_ENV); }; JOURNAL_DATABASE_URL="$${JOURNAL_DATABASE_URL:-$$DATABASE_URL}"; fi;
LOAD_NOTIFICATION_DATABASE_URL := if [ -z "$$NOTIFICATION_DATABASE_URL" ]; then [ -n "$$DATABASE_URL" ] || { $(LOAD_ENV); }; NOTIFICATION_DATABASE_URL="$${NOTIFICATION_DATABASE_URL:-$$DATABASE_URL}"; fi;
LOAD_BILLING_DATABASE_URL := if [ -z "$$BILLING_DATABASE_URL" ]; then [ -n "$$DATABASE_URL" ] || { $(LOAD_ENV); }; BILLING_DATABASE_URL="$${BILLING_DATABASE_URL:-$$DATABASE_URL}"; fi;

.DEFAULT_GOAL := help

.PHONY: help
help: ## Show available targets
	@awk 'BEGIN { FS = ":.*## " } /^[a-zA-Z_-]+:.*## / { printf "  %-24s %s\n", $$1, $$2 }' $(MAKEFILE_LIST)

.PHONY: dev build build-all build-server build-cli build-auth build-policy build-journal build-notification build-billing build-worker build-gateway generate proto fix format lint test

dev: ## Run the application
	go run ./cmd/monitoring

build: build-all ## Compile all service and CLI binaries to bin/

build-all: build-server build-cli build-auth build-policy build-journal build-notification build-billing build-worker build-gateway ## Compile all binaries to bin/

build-server: ## Compile the legacy server binary to bin/monitoring
	go build -trimpath -o bin/monitoring ./cmd/monitoring

build-cli: ## Compile the CLI binary to bin/$(CLI_NAME)
	go build -trimpath -o bin/$(CLI_NAME) ./cmd/agent-undo

build-auth: ## Compile the auth service binary to bin/auth
	go build -trimpath -o bin/auth ./cmd/auth

build-policy: ## Compile the policy service binary to bin/policy
	go build -trimpath -o bin/policy ./cmd/policy

build-journal: ## Compile the journal service binary to bin/journal
	go build -trimpath -o bin/journal ./cmd/journal

build-notification: ## Compile the notification service binary to bin/notification
	go build -trimpath -o bin/notification ./cmd/notification

build-billing: ## Compile the billing service binary to bin/billing
	go build -trimpath -o bin/billing ./cmd/billing

build-worker: ## Compile the worker binary to bin/worker
	go build -trimpath -o bin/worker ./cmd/worker

build-gateway: ## Compile the gateway binary to bin/gateway
	go build -trimpath -o bin/gateway ./cmd/gateway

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

.PHONY: migrate migrate-auth migrate-policy migrate-journal migrate-notification migrate-billing migrate-down migrate-auth-down migrate-policy-down migrate-journal-down migrate-notification-down migrate-billing-down migrate-new migrate-auth-new migrate-policy-new migrate-journal-new migrate-notification-new migrate-billing-new

migrate: migrate-auth migrate-policy migrate-journal migrate-notification migrate-billing ## Apply all migrations

migrate-auth: ## Apply auth_db migrations
	@$(LOAD_AUTH_DATABASE_URL) $(GOOSE_AUTH) postgres "$$AUTH_DATABASE_URL" up

migrate-policy: ## Apply policy_db migrations
	@$(LOAD_POLICY_DATABASE_URL) $(GOOSE_POLICY) postgres "$$POLICY_DATABASE_URL" up

migrate-journal: ## Apply journal_db migrations
	@$(LOAD_JOURNAL_DATABASE_URL) $(GOOSE_JOURNAL) postgres "$$JOURNAL_DATABASE_URL" up

migrate-notification: ## Apply notification_db migrations
	@$(LOAD_NOTIFICATION_DATABASE_URL) $(GOOSE_NOTIFICATION) postgres "$$NOTIFICATION_DATABASE_URL" up

migrate-billing: ## Apply billing_db migrations
	@$(LOAD_BILLING_DATABASE_URL) $(GOOSE_BILLING) postgres "$$BILLING_DATABASE_URL" up

migrate-down: migrate-auth-down migrate-policy-down migrate-journal-down migrate-notification-down migrate-billing-down ## Roll back the last migration in all databases

migrate-auth-down: ## Roll back the last auth_db migration
	@$(LOAD_AUTH_DATABASE_URL) $(GOOSE_AUTH) postgres "$$AUTH_DATABASE_URL" down

migrate-policy-down: ## Roll back the last policy_db migration
	@$(LOAD_POLICY_DATABASE_URL) $(GOOSE_POLICY) postgres "$$POLICY_DATABASE_URL" down

migrate-journal-down: ## Roll back the last journal_db migration
	@$(LOAD_JOURNAL_DATABASE_URL) $(GOOSE_JOURNAL) postgres "$$JOURNAL_DATABASE_URL" down

migrate-notification-down: ## Roll back the last notification_db migration
	@$(LOAD_NOTIFICATION_DATABASE_URL) $(GOOSE_NOTIFICATION) postgres "$$NOTIFICATION_DATABASE_URL" down

migrate-billing-down: ## Roll back the last billing_db migration
	@$(LOAD_BILLING_DATABASE_URL) $(GOOSE_BILLING) postgres "$$BILLING_DATABASE_URL" down

migrate-new: ## Create a migration (make migrate-new name=create_users)
	@test -n "$(name)" || { echo "usage: make migrate-new name=<migration_name>"; exit 1; }
	$(GOOSE) create $(name) sql

migrate-auth-new: ## Create an auth_db migration (make migrate-auth-new name=...)
	@test -n "$(name)" || { echo "usage: make migrate-auth-new name=<migration_name>"; exit 1; }
	$(GOOSE_AUTH) create $(name) sql

migrate-policy-new: ## Create a policy_db migration (make migrate-policy-new name=...)
	@test -n "$(name)" || { echo "usage: make migrate-policy-new name=<migration_name>"; exit 1; }
	$(GOOSE_POLICY) create $(name) sql

migrate-journal-new: ## Create a journal_db migration (make migrate-journal-new name=...)
	@test -n "$(name)" || { echo "usage: make migrate-journal-new name=<migration_name>"; exit 1; }
	$(GOOSE_JOURNAL) create $(name) sql

migrate-notification-new: ## Create a notification_db migration (make migrate-notification-new name=...)
	@test -n "$(name)" || { echo "usage: make migrate-notification-new name=<migration_name>"; exit 1; }
	$(GOOSE_NOTIFICATION) create $(name) sql

migrate-billing-new: ## Create a billing_db migration (make migrate-billing-new name=...)
	@test -n "$(name)" || { echo "usage: make migrate-billing-new name=<migration_name>"; exit 1; }
	$(GOOSE_BILLING) create $(name) sql
