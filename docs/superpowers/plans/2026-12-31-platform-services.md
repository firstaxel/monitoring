# Open-Core & SaaS Platform Services Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Evolve `monitoring` / `agent-undo` across three clean waves into an open-core platform: (Wave 1) zero-server local SQLite OSS CLI + embedded auto-migrations, (Wave 2) self-contained Auth, remote `--server` Connect-Go ingest, NATS JetStream `cmd/worker`, Notifications/Email, pluggable Stripe Billing, Redis caching/rate-limiting, and OTel/Prometheus observability, and (Wave 3) Human-in-the-Loop Approvals, S3/R2 snapshot offload, and compliance audit exports.

**Architecture:** One Go repository with strict database-per-service isolation (`policy_db`, `journal_db`, `auth_db`, `notification_db`, `billing_db`, `approval_db`, plus embedded local SQLite), proto-first Buf + Connect-Go contracts, and three focused binaries: `cmd/agent-undo` (OSS CLI + MCP proxy), `cmd/monitoring` (Connect-Go control-plane API server + Stripe webhook endpoint), and `cmd/worker` (NATS JetStream async consumers + advisory-locked cron jobs).

**Tech Stack:** Go `1.27.2`, `chi/v5`, `connectrpc.com/connect`, `buf`, `pgx/v5`, `sqlc`, `goose/v3` (`//go:embed`), `aarondl/null/v9`, `modernc.org/sqlite`, `golang.org/x/crypto/argon2`, `github.com/nats-io/nats.go`, `github.com/redis/go-redis/v9`, `go.opentelemetry.io/otel`, `github.com/prometheus/client_golang`, `kiri` Compose profiles (`postgres:19-alpine`, `nats:2.11-alpine`, `redis:8-alpine`, `axllent/mailpit`, `jaeger`, `prometheus`, `grafana`).

**Spec:** [docs/superpowers/specs/2026-12-31-platform-services-design.md](../specs/2026-12-31-platform-services-design.md)

## Global Constraints

- Preserve Go `1.27.2` in `go.mod`, the `pkg/` layout, and `AGENTS.md` resource/error/logging conventions.
- Never hand-edit generated code under `pkg/db/*/sqlc/` or `gen/`; always regenerate via `make generate`.
- Never add, write, run, propose, or plan tests unless explicitly requested (per `AGENTS.md`). Verify every task with `make generate` (when schemas/queries/protos change), `go mod tidy` (when dependencies change), `make format`, `make lint`, and `make build`.
- All `slog` calls must use typed attributes (`slog.String`, `slog.Int`, `slog.Any`, etc.), `*Context` methods whenever a `context.Context` is in scope, `snake_case` keys, and lowercase messages except proper nouns.
- Preserve zero breaking changes to existing `policy.v1.PolicyService` and `journal.v1.RunService` Protobuf contracts.
- Preserve `os.Stderr`-only logging from line 1 of `cmd/agent-undo/main.go` across all storage/transport modes (SQLite, `--server`, direct Postgres).
- Enforce database-per-service isolation: no cross-database SQL joins; domains interact only via Go interfaces, Connect-Go RPCs, or `pkg/events` messages.
- Keep `BILLING_ENABLED=false` (default) runnable with zero Stripe keys, zero `billing_db`, and `NoopQuotaEnforcer`; keep `NATS_URL` and `REDIS_URL` optional with clean in-process fallbacks.
- Keep `.env.example`, `compose.yaml` (`kiri`, Postgres on `127.0.0.1:5433:5432`, volume `monitoring-postgres-data`), and `Makefile` (`DOCKER ?= kiri`, `CLI_NAME ?= agent-undo`) in sync with all `Config` fields and binaries.

## Review Focus

1. **Multi-tenant server-side isolation (`AUTH_MODE=enforced`):** Verify `cmd/monitoring` never executes host `filesystem` writes or reads `os.Getenv(AuthEnv)` secrets on behalf of tenants unless `ALLOW_SERVER_LOCAL_ADAPTERS=true`, and that outgoing REST rollbacks and notification webhooks block SSRF targets (loopback, RFC1918, `169.254.169.254`) unless `ALLOW_PRIVATE_WEBHOOKS=true`.
2. **Secret & credential hygiene:** Verify plaintext `au_...` API keys, Argon2id password hashes, encrypted `notification_channels.config_encrypted`, and `connector_secrets` are never logged or returned after creation, and that Stripe webhooks reject invalid HMAC signatures and deduplicate via `stripe_events.event_id`.
3. **Never lose audit logs or block rollbacks under quota:** Verify hard monthly quotas gate only at `StartRun`, never reject `IngestService.RecordAction` after a downstream mutation already ran, and never block `RollbackRun`, `RollbackToSeq`, or `BeginRollback`.
4. **Streaming & long-wait timeout safety:** Verify `ApprovalService.RequestAndWatchApproval` (like `RunService.WatchRun`) clears HTTP `WriteTimeout` via `http.NewResponseController`, flushes initial headers, and is idempotent by `(run_id, client_request_id)` across reconnects.
5. **Advisory-lock & fallback discipline:** Verify SQLite `TryAdvisoryLock` prevents concurrent rollbacks locally, `cmd/worker` cron jobs coordinate via `TryAdvisoryLock`, and omitting `NATS_URL` / `REDIS_URL` / `BILLING_ENABLED` degrades cleanly without panics or goroutine leaks.

---

## File Structure

### Wave 1 — Open-Source Zero-Server & Self-Host Foundation
- Create: `pkg/db/migrate/migrate.go` — embedded `//go:embed` `goose` migration runner for Postgres domains and SQLite.
- Modify: `scripts/init-dbs.sql`, `pkg/bootstrap/bootstrap.go`, `cmd/monitoring/main.go`, `compose.yaml`, `.env.example` — add `AUTO_MIGRATE` and initialize all service DBs.
- Create: `pkg/db/sqlite/db.go`, `pkg/db/sqlite/policy.go`, `pkg/db/sqlite/journal.go`, `pkg/db/sqlite/migrations/20261231000001_init.sql` — pure-Go SQLite backend implementing `service.PolicyRepository` and `service.JournalRepository`.
- Modify: `cmd/agent-undo/main.go` — default to zero-server SQLite (`~/.local/share/agent-undo/undo.db`), add `agent-undo init`.
- Create: `LICENSE`, `README.md`, `.goreleaser.yaml` — OSS quickstart, MCP snippets, cross-platform binary releases.

### Wave 2 — Auth, Remote Ingest (`--server`), & SaaS Platform Services
- Create: `pkg/db/auth/` (`migrations/`, `queries/`, `sqlc.yaml`, `db.go`, `sqlc/*`), `proto/auth/v1/auth.proto`, `gen/auth/v1/*`, `pkg/service/auth.go`, `pkg/handler/auth.go`, `pkg/middleware/auth.go`.
- Create: `pkg/db/policy/migrations/20261231000002_create_connector_secrets.sql`, `pkg/db/policy/queries/secrets.sql`, `pkg/netutil/ssrf.go`; Modify: `pkg/adapter/rest.go`, `pkg/service/rollback.go`, `pkg/service/policy.go` — multi-tenant server adapter isolation & encrypted connector secrets.
- Create: `proto/ingest/v1/ingest.proto`, `gen/ingest/v1/*`, `pkg/handler/ingest.go`, `pkg/mcp/remote.go`; Modify: `pkg/service/rollback.go`, `cmd/agent-undo/main.go` — `--server` mode with local rollback write-back.
- Create: `pkg/events/events.go`, `pkg/events/nats.go`, `pkg/events/memory.go`, `pkg/ratelimit/ratelimit.go`, `pkg/ratelimit/redis.go`, `pkg/ratelimit/memory.go`, `pkg/middleware/ratelimit.go`.
- Create: `pkg/db/notification/` (`migrations/`, `queries/`, `sqlc.yaml`, `db.go`, `sqlc/*`), `proto/notification/v1/notification.proto`, `gen/notification/v1/*`, `pkg/email/email.go`, `pkg/email/smtp.go`, `pkg/email/resend.go`, `pkg/email/templates.go`, `pkg/notify/notify.go`, `pkg/notify/webhook.go`, `pkg/notify/chat.go`, `pkg/service/notification.go`, `pkg/handler/notification.go`.
- Create: `pkg/db/billing/` (`migrations/`, `queries/`, `sqlc.yaml`, `db.go`, `sqlc/*`), `proto/billing/v1/billing.proto`, `gen/billing/v1/*`, `pkg/billing/enforcer.go`, `pkg/billing/stripe.go`, `pkg/service/billing.go`, `pkg/handler/billing.go`.
- Create: `pkg/db/journal/migrations/20261231000002_add_snapshots_pruned_at.sql`; Modify: `pkg/db/journal/queries/actions.sql` — retention pruning support.
- Create: `cmd/worker/main.go`, `pkg/workerjobs/consumers.go`, `pkg/workerjobs/cron.go` — NATS JetStream consumers & scheduled jobs.
- Create: `pkg/telemetry/telemetry.go` — OTel tracing & Prometheus `/metrics`.
- Create: `pkg/middleware/internal_auth.go`, `pkg/gateway/*`, `cmd/gateway/main.go`, `cmd/auth/main.go`, `cmd/policy/main.go`, `cmd/journal/main.go`, `cmd/notification/main.go`, `cmd/billing/main.go`; Modify: `pkg/bootstrap/bootstrap.go`, `proto/auth/v1/auth.proto`, `proto/billing/v1/billing.proto`, `pkg/db/auth/*`, `pkg/service/auth.go`, `pkg/handler/auth.go`, `cmd/agent-undo/main.go`, `Dockerfile`, `Makefile`, `compose.yaml`, `.env.example`, `README.md`; Create: `scripts/install-cli.sh`, `scripts/install-server.sh` — strict 1-binary-per-DB split, frontend-secure Go API gateway, CLI device-code login, and `curl | sh` installers.

### Wave 3 — Paid Team Differentiation
- Create: `pkg/db/approval/` (`migrations/`, `queries/`, `sqlc.yaml`, `db.go`, `sqlc/*`), `proto/approval/v1/approval.proto`, `gen/approval/v1/*`, `pkg/service/approval.go`, `pkg/handler/approval.go`; Modify: `pkg/policy/policy.go`, `pkg/service/intercept.go`, `pkg/mcp/remote.go`, `cmd/monitoring/main.go`, `cmd/worker/main.go` — `REQUIRE_APPROVAL` human-in-the-loop flow.
- Create: `pkg/storage/storage.go`, `pkg/storage/s3.go`; Modify: `pkg/service/intercept.go`, `pkg/service/journal.go`, `pkg/workerjobs/cron.go` — S3/R2 large snapshot offload & pruning.
- Create: `pkg/export/export.go`; Modify: `proto/journal/v1/journal.proto`, `pkg/service/journal.go`, `pkg/handler/journal.go`, `pkg/workerjobs/consumers.go` — async CSV/JSON audit export bundles & SIEM streaming.

---

## Wave 1: Open-Source Zero-Server & Self-Host Foundation

### Task 1: Embedded Auto-Migrations (`pkg/db/migrate`) & Database Init

**Files:**
- Create: `pkg/db/migrate/migrate.go`
- Modify: `scripts/init-dbs.sql`
- Modify: `pkg/bootstrap/bootstrap.go`
- Modify: `cmd/monitoring/main.go`, `compose.yaml`, `.env.example`

**Interfaces:**
- Produces:
  - `migrate.UpPostgres(ctx context.Context, dsn string, migrations fs.FS, dir string) error`
  - `migrate.UpSQLite(ctx context.Context, db *sql.DB, migrations fs.FS, dir string) error`
  - Embedded `FS` exports on `pkg/db/policy` (`policy.Migrations`) and `pkg/db/journal` (`journal.Migrations`)

- [ ] **Step 1: Export embedded migration filesystems from `pkg/db/policy` and `pkg/db/journal`**

  Add `//go:embed migrations/*.sql` (`var Migrations embed.FS`) in `pkg/db/policy/db.go` and `pkg/db/journal/db.go`.

- [ ] **Step 2: Implement `pkg/db/migrate/migrate.go`**

  Use `goose.NewProvider` (from `github.com/pressly/goose/v3`) with the embedded `fs.FS` and `pgx/v5/stdlib` (`pgxpool` or `sql.Open("pgx", dsn)`) for Postgres, plus `goose.DialectSQLite3` for SQLite. Log applied migration versions via `slog.InfoContext`.

- [ ] **Step 3: Wire `AUTO_MIGRATE` and expand `scripts/init-dbs.sql`**

  Add `AutoMigrate bool` (`env:"AUTO_MIGRATE,default=false"`) to `bootstrap.Config`, enable `AUTO_MIGRATE: "true"` in `compose.yaml` `app` service, sync `.env.example`, and call `migrate.UpPostgres` at `cmd/monitoring` startup when `AutoMigrate` is true. Add `auth_db`, `notification_db`, `billing_db`, and `approval_db` creation statements to `scripts/init-dbs.sql`.

- [ ] **Step 4: Verify**

  Run: `go mod tidy && make format && make lint && make build`
  Expected: Exit 0; `0 issues.`; both `bin/monitoring` and `bin/agent-undo` compile.

---

### Task 2: Pure-Go Local SQLite Backend (`pkg/db/sqlite`)

**Files:**
- Create: `pkg/db/sqlite/migrations/20261231000001_init.sql`
- Create: `pkg/db/sqlite/db.go`
- Create: `pkg/db/sqlite/policy.go`
- Create: `pkg/db/sqlite/journal.go`

**Interfaces:**
- Consumes: `pkg/db/migrate`, `pkg/service` (`PolicyRepository`, `JournalRepository`), `pkg/db/policy/sqlc`, `pkg/db/journal/sqlc`, `modernc.org/sqlite`
- Produces:
  - `sqlite.Store` implementing both `service.PolicyRepository` and `service.JournalRepository` (with compile-time interface assertions)
  - `sqlite.Open(ctx context.Context, dbPath string) (*Store, error)`
  - `(*Store).Close() error`, `(*Store).Ping(ctx context.Context) error`

- [ ] **Step 1: Write SQLite schema migration in `pkg/db/sqlite/migrations/20261231000001_init.sql`**

  Mirror `policies`, `policy_versions`, `runs`, and `actions` tables using `TEXT` UUIDs/JSON/RFC3339 timestamps, `UNIQUE (tenant_id, version)`, `UNIQUE (run_id, seq_num)`, and matching indexes.

- [ ] **Step 2: Implement `Open`, WAL setup, auto-migration, and lock table in `pkg/db/sqlite/db.go`**

  Create parent directories (`0o700`), open `modernc.org/sqlite` with `PRAGMA journal_mode=WAL`, `PRAGMA foreign_keys=ON`, `PRAGMA busy_timeout=5000`, set `SetMaxOpenConns(1)` for serialized writes, run `migrate.UpSQLite`, and implement `TryAdvisoryLock(ctx, key int64)` using an in-process mutex map plus an `advisory_locks` table (or `flock` sidecar lock file) so cross-process CLI rollbacks cannot collide.

- [ ] **Step 3: Implement `PolicyRepository` (`policy.go`) and `JournalRepository` (`journal.go`)**

  Translate `pgtype.UUID` ↔ canonical UUID strings and `sql.ErrNoRows` → `pgx.ErrNoRows` (so `db.IsNotFound` works identically), implement `InTx` with transaction-scoped queriers, and implement every `policysqlc.Querier` and `journalsqlc.Querier` method identically to Postgres.

- [ ] **Step 4: Verify**

  Run: `go mod tidy && make format && make lint && make build`
  Expected: Exit 0; `0 issues.`.

---

### Task 3: Zero-Server SQLite Default in `cmd/agent-undo`, `agent-undo init`, & OSS Release Files

**Files:**
- Modify: `cmd/agent-undo/main.go`
- Modify: `pkg/bootstrap/bootstrap.go`, `.env.example`
- Create: `LICENSE`, `README.md`, `.goreleaser.yaml`

**Interfaces:**
- Consumes: `pkg/db/sqlite` (`sqlite.Open`), `pkg/policy`
- Produces:
  - `agent-undo` default local SQLite path `~/.local/share/agent-undo/undo.db` (`--db` / `AGENT_UNDO_DB_PATH`) when no Postgres URL is set
  - `agent-undo init [--policy ./policy.json]` command generating starter fail-closed config + MCP client setup snippets

- [ ] **Step 1: Add SQLite default backend selection to `cmd/agent-undo/main.go`**

  Add `AgentUndoDBPath string` (`env:"AGENT_UNDO_DB_PATH"`) to `bootstrap.Config` and `--db` flag to `proxy`/`runs`/`inspect`/`rollback`. When neither `JOURNAL_DATABASE_URL` nor `DATABASE_URL` is set, open `sqlite.Open(ctx, resolvedDBPath)` and wire `PolicyService` + `JournalService` directly against `*sqlite.Store` with zero Postgres requirement.

- [ ] **Step 2: Implement `agent-undo init` subcommand**

  Write a safe fail-closed `./policy.json` (scoped to `allowed_roots: ["."]`) if not already present, and print copy-paste MCP JSON configs for Claude Code, Claude Desktop, and Cursor to `os.Stdout`.

- [ ] **Step 3: Add `LICENSE`, `README.md`, and `.goreleaser.yaml`**

  Add Apache-2.0 `LICENSE`, a clear `README.md` covering 60-second local SQLite quickstart, self-hosted `kiri`/`docker compose` setup, CLI commands, and fail-closed security model, and `.goreleaser.yaml` building `agent-undo` for Linux/macOS/Windows (`CGO_ENABLED=0`).

- [ ] **Step 4: Verify**

  Run: `make format && make lint && make build`
  Expected: Exit 0; `./bin/agent-undo --help` lists `init`, `proxy`, `runs`, `inspect`, `rollback`.

---

## Wave 2: Auth, Remote Ingest (`--server`), & SaaS Platform Services

### Task 4: Auth Database (`pkg/db/auth`), Protobuf (`proto/auth/v1`), & `AuthService`

**Files:**
- Create: `pkg/db/auth/migrations/20261231000001_create_auth.sql`
- Create: `pkg/db/auth/queries/auth.sql`
- Create: `pkg/db/auth/sqlc.yaml`, `pkg/db/auth/db.go`
- Generate: `pkg/db/auth/sqlc/*`
- Create: `proto/auth/v1/auth.proto`
- Generate: `gen/auth/v1/*`
- Create: `pkg/service/auth.go`

**Interfaces:**
- Consumes: `pkg/db`, `pkg/db/migrate`, `pkg/apperr`, `golang.org/x/crypto/argon2`
- Produces:
  - `authdb.DB` (`New`, `Close`, `Ping`, `InTx`, `Migrations`, embedded `*authsqlc.Queries`)
  - `service.AuthService` (`Register`, `Login`, `RefreshToken`, `Logout`, `OAuthCallback`, `VerifyEmail`, `CreateOrg`, `ListOrgs`, `InviteMember`, `AcceptInvitation`, `UpdateMemberRole`, `RemoveMember`, `CreateAPIKey`, `ListAPIKeys`, `RevokeAPIKey`, `AuthenticateBearer`, `BootstrapAdmin`)
  - `service.AuthPrincipal` (`UserID`, `OrgID`, `Role`, `Scopes`, `AuthMethod`)

- [ ] **Step 1: Create `auth_db` migration, queries, `sqlc.yaml`, and `pkg/db/auth/db.go`**

  Define `users`, `organizations`, `memberships` (`OWNER`, `ADMIN`, `DEVELOPER`, `AUDITOR`), `invitations`, `sessions`, `oauth_accounts`, and `api_keys` (`key_prefix`, `key_hash` SHA-256 UNIQUE, `scopes TEXT[]`, `revoked_at`, `expires_at`). Export `//go:embed migrations/*.sql`.

- [ ] **Step 2: Define `proto/auth/v1/auth.proto` and regenerate**

  Define `auth.v1.AuthService` RPCs for registration/login/refresh/logout, OAuth callback, email verification, org & member RBAC management, and API key CRUD (returning plaintext `au_live_...` key only in `CreateAPIKeyResponse`). Run `make generate`.

- [ ] **Step 3: Implement `service.AuthService` in `pkg/service/auth.go`**

  Implement Argon2id password hashing, user-scoped signed JWTs (15m TTL) + rotating 30d refresh tokens, `au_live_<32-byte-base62>` SHA-256 API key issuance/verification, `ALLOW_SIGNUP` + `BootstrapAdmin`, verified-email-only OAuth auto-linking, and `AuthenticateBearer(ctx, token, requestedOrgID)` resolving `AuthPrincipal` with membership verification.

- [ ] **Step 4: Verify**

  Run: `make generate && go mod tidy && make format && make lint && make build`
  Expected: Exit 0; `0 issues.`.

---

### Task 5: Auth Interceptor, `AuthHandler`, & Multi-Tenant Server Adapter Security

**Files:**
- Create: `pkg/middleware/auth.go`
- Create: `pkg/handler/auth.go`
- Create: `pkg/netutil/ssrf.go`
- Create: `pkg/db/policy/migrations/20261231000002_create_connector_secrets.sql`, `pkg/db/policy/queries/secrets.sql`
- Modify: `pkg/adapter/rest.go`, `pkg/service/policy.go`, `pkg/service/rollback.go`, `pkg/handler/handler.go`

**Interfaces:**
- Consumes: `service.AuthService`, `gen/auth/v1/authv1connect`, `pkg/apperr`
- Produces:
  - `middleware.AuthInterceptor(auth Authenticator, mode AuthMode, defaultTenantID string) connect.UnaryInterceptorFunc` + streaming interceptor + `middleware.PrincipalFromContext(ctx)`
  - `handler.NewAuthHandler(svc AuthService) *AuthHandler`
  - `netutil.NewSSRFProtectedHTTPClient(allowPrivate bool) *http.Client`
  - `adapter.SecretResolver` (`Resolve(ctx, orgID, name) (string, error)`) for multi-tenant encrypted REST connector credentials
  - Rollback step status `SKIPPED_CLIENT_ONLY` when multi-tenant server skips host `filesystem` rollback

- [ ] **Step 1: Implement `pkg/middleware/auth.go` and `pkg/handler/auth.go`**

  Enforce JWT / `au_...` API key authentication and per-RPC RBAC (`AUDITOR` read-only, `DEVELOPER` proxy/inspect/rollback, `ADMIN`/`OWNER` policy/members/billing) when `AUTH_MODE=enforced`; fall back cleanly to `defaultTenantID` when `AUTH_MODE=disabled`. Update `resolveTenantID` in `pkg/handler/handler.go` to prefer `AuthPrincipal.OrgID`.

- [ ] **Step 2: Implement `pkg/netutil/ssrf.go` and encrypted `connector_secrets` in `policy_db`**

  Add `DialContext` SSRF protection rejecting loopback, link-local (`169.254.0.0/16`, `fe80::/10`), and RFC1918 private ranges unless `allowPrivate` is true. Add `connector_secrets` (`org_id`, `name`, `ciphertext BYTEA` AES-256-GCM via `ENCRYPTION_KEY`) to `policy_db` and regenerate `pkg/db/policy/sqlc/`.

- [ ] **Step 3: Harden multi-tenant server-side adapters**

  When `AUTH_MODE=enforced` and `ALLOW_SERVER_LOCAL_ADAPTERS=false`, configure `cmd/monitoring`'s `adapter.Registry` with an SSRF-protected REST client + `policy_db` `SecretResolver` (never calling `os.Getenv(AuthEnv)`), and skip client-local `filesystem` actions during server-side `RollbackRun`/`RollbackToSeq` with `SKIPPED_CLIENT_ONLY`.

- [ ] **Step 4: Verify**

  Run: `make generate && make format && make lint && make build`
  Expected: Exit 0; `0 issues.`.

---

### Task 6: Remote Ingest Service (`proto/ingest/v1`) & `agent-undo --server` Mode

**Files:**
- Create: `proto/ingest/v1/ingest.proto`
- Generate: `gen/ingest/v1/*`
- Create: `pkg/handler/ingest.go`
- Create: `pkg/mcp/remote.go`
- Modify: `pkg/service/rollback.go`, `pkg/service/journal.go`, `cmd/agent-undo/main.go`

**Interfaces:**
- Consumes: `gen/ingest/v1/ingestv1connect`, `gen/journal/v1/journalv1connect`, `service.JournalService`, `service.PolicyService`, `pkg/middleware`
- Produces:
  - `ingest.v1.IngestService` (`GetEffectivePolicy`, `StartRun`, `RecordAction`, `CompleteRun`, `BeginRollback`, `ReportRollbackStep`, `FinishRollback`)
  - `mcp.NewRemoteInterceptor(serverURL, apiKey string, client *http.Client, localAdapters *adapter.Registry) *RemoteInterceptor`
  - `agent-undo --server <url> --api-key <key>` across `proxy`, `runs`, `inspect`, and `rollback`

- [ ] **Step 1: Define `proto/ingest/v1/ingest.proto` and regenerate**

  Define `GetEffectivePolicy` (with `if_none_match_version`), `StartRun`, `RecordAction`, `CompleteRun`, and rollback coordination RPCs (`BeginRollback`, `ReportRollbackStep`, `FinishRollback`). Run `make generate`.

- [ ] **Step 2: Implement server-side rollback coordination & `pkg/handler/ingest.go`**

  Add `RecordRemoteAction`, `BeginRemoteRollback`, `ReportRemoteRollbackStep`, and `FinishRemoteRollback` to `JournalService` (using lease/advisory lock token so local rollbacks write step & run statuses back atomically) and expose via `IngestHandler` requiring `proxy:write` / `runs:rollback` scopes.

- [ ] **Step 3: Implement `pkg/mcp/remote.go` and wire `--server` in `cmd/agent-undo/main.go`**

  Implement remote intercept loop: fetch effective policy via `GetEffectivePolicy` (fail closed `BLOCKED` if server unreachable on mutating calls), run local `CaptureBeforeState`/`CaptureAfterState`/`BuildInversePlan`, report via `RecordAction`. Wire `agent-undo runs` and `inspect` to `RunService`, and `agent-undo rollback --server` to `BeginRollback` → local adapter `ExecuteRollback` → `ReportRollbackStep` → `FinishRollback`. Reject passing both `--server` and `--policy` as a startup error.

- [ ] **Step 4: Verify**

  Run: `make generate && make format && make lint && make build`
  Expected: Exit 0; `0 issues.`.

---

### Task 7: Event Bus (`pkg/events` NATS JetStream + Memory Fallback) & Redis Rate Limiter (`pkg/ratelimit`)

**Files:**
- Create: `pkg/events/events.go`, `pkg/events/nats.go`, `pkg/events/memory.go`
- Create: `pkg/ratelimit/ratelimit.go`, `pkg/ratelimit/redis.go`, `pkg/ratelimit/memory.go`
- Create: `pkg/middleware/ratelimit.go`
- Modify: `compose.yaml` (add `platform` profile with `nats:2.11-alpine`, `redis:8-alpine`, `axllent/mailpit`)

**Interfaces:**
- Produces:
  - `events.Bus` (`Publish(ctx, subject, msg)`, `Subscribe(ctx, stream, consumer, subject, handler)`, `Close()`)
  - `events.NewNATSBus(ctx, natsURL)` (provisions `AGENT_EVENTS`, `JOBS_EMAIL`, `JOBS_WEBHOOK`, `JOBS_METERING`, `DLQ` JetStream streams) & `events.NewMemoryBus(bufferSize)`
  - `ratelimit.Limiter` (`Allow(ctx, key, limit, window) (allowed bool, retryAfter time.Duration, err error)`)
  - `ratelimit.NewRedisLimiter(client)` & `ratelimit.NewMemoryLimiter()`
  - `middleware.RateLimitInterceptor(limiter)`

- [ ] **Step 1: Implement `pkg/events` with NATS JetStream and in-process fallback**

  Define typed event envelopes (`ActionRecordedEvent`, `RollbackEvent`, `PolicyUpdatedEvent`, `QuotaWarningEvent`, `EmailJob`, `WebhookJob`, `MeteringEvent`) with `event_id`, `org_id`, `occurred_at`, and trace headers. Provision durable streams with max-deliveries → `DLQ` routing in `nats.go`, and clean channel dispatch in `memory.go`.

- [ ] **Step 2: Implement `pkg/ratelimit` and `pkg/middleware/ratelimit.go`**

  Implement sliding-window rate limiting on `github.com/redis/go-redis/v9` (plus short-TTL key/membership cache helpers with NATS invalidation) and an in-memory fallback when `REDIS_URL` is empty. Map exceeded limits to `connect.CodeResourceExhausted`.

- [ ] **Step 3: Add `platform` profile services to `compose.yaml`**

  Add `nats` (`nats:2.11-alpine`, `-js`, `4222`/`8222`), `redis` (`redis:8-alpine`, `6379`), and `mailpit` (`axllent/mailpit:latest`, `1025`/`8025`) under `profiles: ["platform"]` so `make db` remains Postgres-only.

- [ ] **Step 4: Verify**

  Run: `go mod tidy && make format && make lint && make build`
  Expected: Exit 0; `0 issues.`.

---

### Task 8: Notification & Email Service (`pkg/db/notification`, `pkg/email`, `pkg/notify`)

**Files:**
- Create: `pkg/db/notification/` (`migrations/`, `queries/`, `sqlc.yaml`, `db.go`, `sqlc/*`)
- Create: `proto/notification/v1/notification.proto`; Generate: `gen/notification/v1/*`
- Create: `pkg/email/email.go`, `pkg/email/smtp.go`, `pkg/email/resend.go`, `pkg/email/templates.go`
- Create: `pkg/notify/notify.go`, `pkg/notify/webhook.go`, `pkg/notify/chat.go`
- Create: `pkg/service/notification.go`, `pkg/handler/notification.go`

**Interfaces:**
- Consumes: `pkg/netutil` (SSRF client), `pkg/events`, `pkg/apperr`
- Produces:
  - `notificationdb.DB` (`Migrations`, `InTx`, embedded `*notificationsqlc.Queries`)
  - `email.Sender` (`Send(ctx, Message) error`) with `SMTP` (Mailpit/generic) and `Resend` providers + embedded Go `html/template` & `text/template` templates
  - `notify.Dispatcher` (`SendSlack`, `SendDiscord`, `SendPagerDuty`, `SendSignedWebhook` with `X-AgentUndo-Signature: v1=<hmac-sha256>`)
  - `service.NotificationService` & `handler.NotificationHandler` (`CreateChannel`, `ListChannels`, `DeleteChannel`, `CreateAlertRule`, `ListAlertRules`, `DeleteAlertRule`, `ListDeliveries`, `SendTestNotification`, `EvaluateEvent`)

- [ ] **Step 1: Create `notification_db` schema, queries, proto, and regenerate**

  Create `notification_channels` (AES-256-GCM `config_encrypted`), `alert_rules`, and `notification_deliveries`. Define `proto/notification/v1/notification.proto` and run `make generate`.

- [ ] **Step 2: Implement `pkg/email` and `pkg/notify`**

  Implement SMTP sender (works out of the box with local `axllent/mailpit` on `localhost:1025`) and Resend HTTP sender using `pkg/retry` (retrying only 429/5xx). Implement Slack, Discord, PagerDuty, and HMAC-SHA256 signed webhook dispatchers over `netutil.NewSSRFProtectedHTTPClient`.

- [ ] **Step 3: Implement `NotificationService` & `NotificationHandler`**

  Encrypt/decrypt channel configs via `ENCRYPTION_KEY`, never return raw secrets in `ListChannels`, match incoming `AGENT_EVENTS` against `alert_rules` (`event_type` + `path.Match` `tool_pattern`), and enqueue `JOBS_EMAIL`/`JOBS_WEBHOOK` jobs onto `events.Bus`.

- [ ] **Step 4: Verify**

  Run: `make generate && make format && make lint && make build`
  Expected: Exit 0; `0 issues.`.

---

### Task 9: Pluggable Stripe Billing Service (`pkg/db/billing`, `pkg/billing`)

**Files:**
- Create: `pkg/db/billing/` (`migrations/`, `queries/`, `sqlc.yaml`, `db.go`, `sqlc/*`)
- Create: `proto/billing/v1/billing.proto`; Generate: `gen/billing/v1/*`
- Create: `pkg/billing/enforcer.go`, `pkg/billing/stripe.go`
- Create: `pkg/service/billing.go`, `pkg/handler/billing.go`

**Interfaces:**
- Consumes: `pkg/retry`, `pkg/events`, `pkg/apperr`
- Produces:
  - `billingdb.DB` (`Migrations`, `InTx`, embedded `*billingsqlc.Queries`)
  - `billing.QuotaEnforcer` (`CheckStartRun(ctx, orgID)`, `CheckAddMember(ctx, orgID)`, `RetentionDays(ctx, orgID)`) + `billing.NoopQuotaEnforcer` (used when `BILLING_ENABLED=false`)
  - `service.BillingService` (`GetSubscription`, `ListPlans`, `GetUsage`, `CreateCheckoutSession`, `CreateBillingPortalSession`, `HandleStripeWebhook`, `RecordUsage`, `FlushUnsyncedUsage`)
  - `handler.BillingHandler` (Connect-Go RPCs) + `handler.StripeWebhook` (`POST /webhooks/stripe` with HMAC `Stripe-Signature` verification)

- [ ] **Step 1: Create `billing_db` schema, queries, proto, and regenerate**

  Create `plans` (seeded with `free`/`pro`/`team`/`enterprise`), `subscriptions`, `usage_buckets`, and `stripe_events` (`event_id PK`). Define `proto/billing/v1/billing.proto` and run `make generate`.

- [ ] **Step 2: Implement `pkg/billing/enforcer.go` and `pkg/billing/stripe.go`**

  Implement lightweight Stripe REST API client (`checkout/sessions`, `billing_portal/sessions`, `billing/meter_events`, `Stripe-Signature` HMAC verification with timestamp replay window) using `net/http` + `pkg/retry`. Implement `NoopQuotaEnforcer` and DB-backed `StripeQuotaEnforcer` (gating `StartRun`, emitting `QUOTA_WARNING` at 80%/100%, never blocking rollbacks).

- [ ] **Step 3: Implement `BillingService` and `BillingHandler`**

  Process Stripe webhooks (`checkout.session.completed`, `customer.subscription.updated`, `customer.subscription.deleted`, `invoice.payment_failed`) idempotently inside `billingdb.InTx` inserting into `stripe_events` first.

- [ ] **Step 4: Verify**

  Run: `make generate && make format && make lint && make build`
  Expected: Exit 0; `0 issues.`.

---

### Task 10: Dedicated Background Worker Binary (`cmd/worker`) & Retention Pruning

**Files:**
- Create: `pkg/db/journal/migrations/20261231000002_add_snapshots_pruned_at.sql`
- Modify: `pkg/db/journal/queries/actions.sql` (add `PruneExpiredActionSnapshots` query)
- Regenerate: `pkg/db/journal/sqlc/*`
- Create: `pkg/workerjobs/consumers.go`, `pkg/workerjobs/cron.go`
- Create: `cmd/worker/main.go`

**Interfaces:**
- Consumes: `pkg/events`, `pkg/email`, `pkg/notify`, `pkg/service` (`NotificationService`, `BillingService`), `pkg/db/journal`, `pkg/db/auth`
- Produces:
  - `bin/worker` binary consuming `AGENT_EVENTS`, `JOBS_EMAIL`, `JOBS_WEBHOOK`, `JOBS_METERING` and running advisory-locked schedules (hourly Retention Pruner, 15m Stripe Usage Reporter, daily Session Cleaner)

- [ ] **Step 1: Add `snapshots_pruned_at` migration & pruning query to `journal_db`**

  Add `ALTER TABLE actions ADD COLUMN snapshots_pruned_at TIMESTAMPTZ;` and `PruneExpiredActionSnapshots` clearing `before_state_json`, `after_state_json`, `inverse_plan_json` and stamping `snapshots_pruned_at = NOW()` for actions older than cutoff while keeping audit rows intact. Run `make generate`.

- [ ] **Step 2: Implement JetStream consumers (`pkg/workerjobs/consumers.go`) and cron scheduler (`pkg/workerjobs/cron.go`)**

  Consume `AGENT_EVENTS` (fan out to `NotificationService.EvaluateEvent` and `JOBS_METERING`), `JOBS_EMAIL` (call `email.Sender` + record delivery), `JOBS_WEBHOOK` (call `notify.Dispatcher` + record delivery), and `JOBS_METERING` (increment `usage_buckets`). Run hourly retention pruner (respecting `QuotaEnforcer.RetentionDays` or `DEFAULT_RETENTION_DAYS` when `BILLING_ENABLED=false`), 15m Stripe meter sync (when `BILLING_ENABLED=true`), and daily `auth_db` session/invitation cleanup — each guarded by `TryAdvisoryLock`.

- [ ] **Step 3: Implement `cmd/worker/main.go`**

  Graceful shutdown on `SIGINT`/`SIGTERM`, connects configured DBs + NATS JetStream + health probe endpoint, and drains in-flight messages cleanly on exit.

- [ ] **Step 4: Verify**

  Run: `make generate && make format && make lint && make build`
  Expected: Exit 0; `0 issues.`.

---

### Task 11: OpenTelemetry Tracing & Prometheus Metrics (`pkg/telemetry`)

**Files:**
- Create: `pkg/telemetry/telemetry.go`
- Modify: `compose.yaml` (add `observability` profile with `jaegertracing/jaeger:2.22.0`, `prom/prometheus:latest`, `grafana/grafana:latest`)

**Interfaces:**
- Produces:
  - `telemetry.Setup(ctx, Config) (*Provider, error)` (`Shutdown(ctx)`, `ConnectInterceptor()`, `MetricsHandler() http.Handler`, `RecordAction(...)`, `RecordRollback(...)`)

- [ ] **Step 1: Implement `pkg/telemetry/telemetry.go`**

  Configure OTel TracerProvider exporting to `OTEL_EXPORTER_OTLP_ENDPOINT` (no-op tracer when unset), Connect-Go `otelconnect` interceptor, and Prometheus metrics registry (`agent_undo_actions_total`, `agent_undo_intercept_duration_seconds`, `agent_undo_rollbacks_total`, `agent_undo_active_streams`).

- [ ] **Step 2: Add `observability` profile to `compose.yaml`**

  Wire `jaeger` (`jaegertracing/jaeger:2.22.0`, `4317`/`16686`), `prometheus` (`prom/prometheus:latest`, `9090`), and `grafana` (`grafana/grafana:latest`, `3001`) under `profiles: ["observability"]`.

- [ ] **Step 3: Verify**

  Run: `go mod tidy && make format && make lint && make build`
  Expected: Exit 0; `0 issues.`.

---

### Task 12: Split 1-Binary-Per-DB Services & Zero-Trust Internal Auth

**Files:**
- Create: `pkg/middleware/internal_auth.go`
- Modify: `proto/auth/v1/auth.proto` (add `AuthenticateBearer` internal RPC), `proto/billing/v1/billing.proto` (add `CheckStartRun` / `CheckAddMember` / `GetRetentionDays` internal quota RPCs); Regenerate: `gen/auth/v1/*`, `gen/billing/v1/*`
- Modify: `pkg/handler/auth.go`, `pkg/handler/billing.go`, `pkg/service/journal.go`, `pkg/service/policy.go`, `pkg/service/auth.go` (wire `events.Bus` publishing + Redis invalidation hooks + internal Connect-Go clients for cross-service `PolicyService` and optional `BillingService` calls)
- Create: `cmd/auth/main.go`, `cmd/policy/main.go`, `cmd/journal/main.go`, `cmd/notification/main.go`, `cmd/billing/main.go`
- Modify: `pkg/bootstrap/bootstrap.go`, `Dockerfile`, `Makefile`

**Interfaces:**
- Consumes: Tasks 4–11 (`AuthService`, `PolicyService`, `JournalService`, `IngestHandler`, `NotificationService`, `BillingService`, `events.Bus`, `ratelimit.Cache`, `telemetry.Provider`)
- Produces:
  - `middleware.SignInternalPrincipal(secret, procedure string, p Principal, now time.Time) (http.Header, error)` & `middleware.InternalAuthInterceptor(secret string, mode AuthMode, defaultTenantID string)` (fail-closed HMAC-SHA256 + ±30s timestamp replay check + constant-time verify)
  - 5 dedicated domain service binaries (`bin/auth`, `bin/policy`, `bin/journal`, `bin/notification`, `bin/billing`), each connecting ONLY to its own PostgreSQL DB (`auth_db`, `policy_db`, `journal_db`, `notification_db`, `billing_db`), running `AUTO_MIGRATE` for its own DB, exposing `/livez`, `/readyz`, `/metrics`, and rejecting unsigned direct requests
  - Remote Connect-Go adapters in `cmd/journal` calling `cmd/policy` (`GetEffectivePolicy`) and optional `cmd/billing` (`CheckStartRun`) over signed internal RPCs
  - Multi-stage `Dockerfile` building all service binaries cleanly (`gateway`, `auth`, `policy`, `journal`, `notification`, `billing`, `worker`) and `Makefile` targets (`build-all`, `build-gateway`, `build-auth`, `build-policy`, `build-journal`, `build-notification`, `build-billing`, `build-worker`, `migrate-auth`, `migrate-notification`, `migrate-billing`)

- [ ] **Step 1: Implement `pkg/middleware/internal_auth.go` and additive internal RPCs in `proto/auth/v1` & `proto/billing/v1`**

  Implement HMAC-SHA256 signed internal principal headers (`X-Internal-Principal`, `X-Internal-Timestamp`, `X-Internal-Signature`, binding `procedure` + timestamp + base64 JSON principal with ±30s skew guard and `hmac.Equal`), plus an internal-service-token mode for service-to-service calls (`cmd/journal` -> `cmd/policy`/`cmd/billing`, `cmd/gateway` -> `cmd/auth`). Add `AuthenticateBearer` to `AuthService` and `CheckStartRun` / `CheckAddMember` / `GetRetentionDays` to `BillingService` (rejecting external callers via `DefaultRPCPolicies()` or internal-only guard). Run `make generate`.

- [ ] **Step 2: Consolidate Wave 2 config in `pkg/bootstrap/bootstrap.go` and add event publishing hooks**

  Expand `bootstrap.Config` with all Wave 2 env vars (DB URLs, `INTERNAL_AUTH_SECRET`, `AUTH_SERVICE_URL`, `POLICY_SERVICE_URL`, `JOURNAL_SERVICE_URL`, `NOTIFICATION_SERVICE_URL`, `BILLING_SERVICE_URL`, `CORS_ALLOWED_ORIGINS`, `TRUSTED_PROXIES`, `AUTH_COOKIE_SECURE`, `AUTH_MODE`, `ALLOW_SIGNUP`, `BOOTSTRAP_ADMIN_*`, `ALLOW_SERVER_LOCAL_ADAPTERS`, `JWT_SIGNING_KEY`, `ENCRYPTION_KEY`, OAuth vars, `NATS_URL`, `REDIS_URL`, `EMAIL_PROVIDER`, SMTP/Resend vars, `ALLOW_PRIVATE_WEBHOOKS`, `DEFAULT_RETENTION_DAYS`, `BILLING_ENABLED`, `STRIPE_*`, `OTEL_EXPORTER_OTLP_ENDPOINT`). Add optional `WithEventBus` publishing hooks to `JournalService`, `PolicyService`, and `AuthService` (emitting `agent.events.*` and `agent.events.auth.invalidated`). Consolidate `cmd/worker/main.go` to reuse `bootstrap.Config`.

- [ ] **Step 3: Create the 5 focused 1-binary-per-DB entrypoints (`cmd/auth`, `cmd/policy`, `cmd/journal`, `cmd/notification`, `cmd/billing`), update `Dockerfile` & `Makefile`**

  Each binary owns exactly one DB pool, runs `AUTO_MIGRATE` for that DB only, mounts its Connect-Go handler with `telemetry` + `InternalAuthInterceptor`, publishes its domain events to `events.Bus`, and serves `/livez`, `/readyz`, and `/metrics` with graceful shutdown. Keep `cmd/journal` speaking to `cmd/policy` (effective policy + connector secret resolution for server-side rollbacks) and optional `cmd/billing` (`NoopQuotaEnforcer` when `BILLING_ENABLED=false` or `BILLING_SERVICE_URL` unset) via signed internal Connect-Go clients. Keep `cmd/monitoring` cleanly retired or updated to fail-fast/delegate cleanly (update `Makefile` and `Dockerfile` so all split binaries build cleanly).

- [ ] **Step 4: Verify**

  Run: `make generate && go mod tidy && make format && make lint && make build`
  Expected: Exit 0; `0 issues.`; all binaries compile cleanly.

---

### Task 13: Frontend-Secure Lightweight Go API Gateway (`cmd/gateway`, `pkg/gateway`)

**Files:**
- Create: `pkg/gateway/gateway.go`, `pkg/gateway/auth.go`, `pkg/gateway/cookies.go`, `pkg/gateway/security.go`, `pkg/gateway/proxy.go`
- Create: `cmd/gateway/main.go`

**Interfaces:**
- Consumes: `pkg/middleware` (`DefaultRPCPolicies`, `SignInternalPrincipal`, `Principal`), `pkg/ratelimit` (`Limiter`, `Cache`, `SubscribeInvalidations`), `pkg/events` (`Bus`), `pkg/telemetry`, `gen/auth/v1/authv1connect`
- Produces:
  - `bin/gateway` — single public HTTP/Connect-Go entrypoint routing `/auth.v1.*` -> `AUTH_SERVICE_URL`, `/policy.v1.*` -> `POLICY_SERVICE_URL`, `/journal.v1.*` & `/ingest.v1.*` -> `JOURNAL_SERVICE_URL`, `/notification.v1.*` -> `NOTIFICATION_SERVICE_URL`, `/billing.v1.*` & `POST /webhooks/stripe` -> `BILLING_SERVICE_URL` (404 when billing disabled)
  - Browser/Frontend security layer: strict `CORS_ALLOWED_ORIGINS` allowlist, security headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`, conditional `Strict-Transport-Security`), stripping of all inbound `X-Internal-*` headers, `TRUSTED_PROXIES`-aware client IP extraction, stricter per-IP brute-force rate limit on public auth RPCs + per-org/per-key sliding-window rate limits, request body size caps on non-streaming routes, streaming-safe reverse proxy (`FlushInterval: -1`, cleared `WriteTimeout` for `WatchRun`)
  - Dual refresh-token transport: when browser cookie mode is active (`X-Auth-Cookie-Mode: 1` header or browser cookie present), intercepts `Register`/`Login`/`OAuthCallback`/`RefreshToken` JSON responses to write `Set-Cookie: au_refresh=<token>; HttpOnly; Secure; SameSite=Lax; Path=/auth.v1.AuthService/; Max-Age=2592000` and strip `refresh_token` from the JSON response body; validates `Origin` strictly against `CORS_ALLOWED_ORIGINS` on `RefreshToken`/`Logout` before injecting the cookie refresh token (and clears cookie on `Logout`). Non-browser clients use JSON refresh tokens or `au_live_...` API keys seamlessly.

- [ ] **Step 1: Implement gateway security headers, strict CORS, trusted-proxy IP extraction, and brute-force + org rate limiting (`pkg/gateway/security.go`)**

  Reject disallowed origins on preflight and cookie-authenticated routes; strip every incoming `X-Internal-*` header at the outermost layer; enforce per-IP sliding-window limits on `/auth.v1.AuthService/{Login,Register,RefreshToken,OAuthCallback,StartDeviceAuth}` and per-principal limits on authenticated RPCs; return `429` / Connect `resource_exhausted` with `Retry-After`.

- [ ] **Step 2: Implement Redis-cached remote authentication, RBAC enforcement, and HMAC principal signing (`pkg/gateway/auth.go`)**

  Call `cmd/auth`'s `AuthenticateBearer` RPC over signed internal service auth, cache verified API key & org membership lookups in `ratelimit.Cache` (60s API key / 30s membership, invalidated immediately via `events.SubjectAuthInvalidated`), enforce `middleware.DefaultRPCPolicies()` (rejecting any internal-only RPCs from external callers!), and attach signed `X-Internal-Principal` headers to proxied requests. Bypass bearer auth for public auth RPCs, `/livez`, `/readyz`, and `POST /webhooks/stripe`.

- [ ] **Step 3: Implement HttpOnly refresh-cookie bridge (`pkg/gateway/cookies.go`), streaming-safe reverse proxy (`pkg/gateway/proxy.go`), and `cmd/gateway/main.go`**

  Buffer & transform only JSON auth token responses in cookie mode (never buffering streaming RPCs or Stripe webhooks); set `FlushInterval: -1` and clear HTTP `WriteTimeout` via `http.NewResponseController` for server-streaming routes (`/journal.v1.RunService/WatchRun`); wire `/livez`, `/readyz` (probing configured upstream `/livez`), `/metrics`, OTel tracing, and graceful shutdown in `cmd/gateway/main.go`.

- [ ] **Step 4: Verify**

  Run: `make format && make lint && make build`
  Expected: Exit 0; `0 issues.`; `bin/gateway` compiles cleanly alongside all other binaries.

---

### Task 14: Developer CLI Login (`agent-undo login`), Split `compose.yaml`, & `curl | sh` Installers

**Files:**
- Create: `pkg/db/auth/migrations/20261231000002_create_device_auth_codes.sql`; Modify: `pkg/db/auth/queries/auth.sql`; Regenerate: `pkg/db/auth/sqlc/*`
- Modify: `proto/auth/v1/auth.proto`; Regenerate: `gen/auth/v1/*`
- Modify: `pkg/service/auth.go`, `pkg/handler/auth.go`, `pkg/middleware/auth.go` (add `StartDeviceAuth`, `ApproveDeviceAuth`, `PollDeviceAuth` + RBAC policies)
- Create: `pkg/cliconfig/config.go` (`~/.config/agent-undo/config.json` `0600` persistence)
- Modify: `cmd/agent-undo/main.go` (add `login`, `logout`, `whoami` subcommands, `--local` flag, config-file fallback priority)
- Create: `scripts/install-cli.sh`, `scripts/install-server.sh`
- Modify: `compose.yaml`, `.env.example`, `README.md`

**Interfaces:**
- Consumes: `gen/auth/v1/authv1connect`, `pkg/service/auth.go`, `cmd/gateway`, `.goreleaser.yaml`
- Produces:
  - `AuthService` device-code RPCs: `StartDeviceAuth` (public, returns `device_code`, `user_code`, `verification_uri`, `expires_in`, `interval`), `ApproveDeviceAuth` (authenticated org member with `DEVELOPER`+ role, mints machine-scoped `au_live_...` API key bound to device code), `PollDeviceAuth` (public, returns `PENDING` / `APPROVED` + one-time plaintext `au_live_...` key + `org_id` / `DENIED` / `EXPIRED`, clearing/consuming the code once retrieved!)
  - `agent-undo login [--server <url>] [--api-key <key>] [--name <label>]`, `agent-undo logout`, `agent-undo whoami`, and `--local` override across `proxy`/`runs`/`inspect`/`rollback`
  - `scripts/install-cli.sh` (`curl -fsSL <url>/install-cli.sh | sh` with OS/arch detection + SHA-256 verification against `checksums.txt`)
  - `scripts/install-server.sh` (`curl -fsSL <url>/install-server.sh | sh` detecting `docker`/`kiri`, generating random secrets into `.env`, staging `compose.yaml` + `scripts/init-dbs.sql`, supporting `--dir`, `--port`, `--with-observability`, `--with-billing`, `--non-interactive`, `--dry-run`, waiting for `gateway /readyz`)
  - Split `compose.yaml` running `gateway` (public `:8080`), `auth`, `policy`, `journal`, `notification`, `worker`, `postgres` (`127.0.0.1:5433:5432`), plus optional profiles `billing` (`billing` service), `platform` (`nats`, `redis`, `mailpit`), and `observability` (`jaeger`, `prometheus`, `grafana`) — keeping `make db` Postgres-only!

- [ ] **Step 1: Add device-code CLI login to `auth_db`, `proto/auth/v1`, `AuthService`, `AuthHandler`, and `DefaultRPCPolicies`**

  Store `device_auth_codes` with SHA-256 `device_code_hash` (never plaintext `device_code` in DB), normalized `user_code` (e.g. `XXXX-XXXX`), `status` (`PENDING`, `APPROVED`, `CONSUMED`, `DENIED`, `EXPIRED`), `expires_at` (10m TTL), and AES-256-GCM encrypted one-time handoff key (`secretbox`) cleared immediately when `PollDeviceAuth` consumes it (preventing replay!). Update `cmd/worker` daily session cleaner (or add cleanup query) for expired device codes. Run `make generate`.

- [ ] **Step 2: Implement `pkg/cliconfig/config.go` and `agent-undo login` / `logout` / `whoami` / `--local`**

  Save credentials atomically with `0o600` file perms (`0o700` dir) in `~/.config/agent-undo/config.json`. Support interactive device-code login (printing verification URL + user code and polling cleanly until approved/expired) AND `--api-key au_live_...` direct login. Enforce resolution order: `--local` → flags → env vars → config file → direct Postgres env → SQLite default. Preserve `os.Stderr`-only logging from line 1 of `cmd/agent-undo/main.go`.

- [ ] **Step 3: Write `scripts/install-cli.sh` and `scripts/install-server.sh`, update split `compose.yaml`, `.env.example`, and `README.md`**

  Make both installer scripts POSIX `#!/bin/sh` (`set -eu`), lint-clean (no bashisms), safe on macOS + Linux, with `--version`, `--dry-run`, and SHA-256 verification on CLI downloads. Update `compose.yaml` for the strict 1-binary-per-DB services behind `gateway` (zero host ports on internal services; `make db` stays Postgres-only on `127.0.0.1:5433:5432`), sync every env var to `.env.example`, and document CLI install, `agent-undo login`, and self-host deployment in `README.md`.

- [ ] **Step 4: Verify**

  Run: `make generate && make format && make lint && make build` and `sh -n scripts/install-cli.sh && sh -n scripts/install-server.sh`
  Expected: Exit 0; `0 issues.`; all binaries compile cleanly and both shell scripts pass syntax validation.

---

## Wave 3: Paid Team Differentiation

### Wave 3 Polish & Cleanup Backlog (Deferred from Wave 2)

- **Auth/Crypto:** stricter PHC Argon2id parsing, `verifyJWT` `.Strict()` base64 / `Iat <= 0`, `users.email` lowercase `CHECK`, unverified OAuth verification token, `authenticateAPIKey` defer `cancel()`, optional `secretbox` GCM AAD helpers, `cloneRPCPolicy` role-case normalization, `ListConnectorSecretNames` empty slice vs `nil`.
- **Events/Notify/Billing/CLI:** `MemoryBus` struct map key & cloning `msg` across retries, `middleware/ratelimit.go` short-circuiting canceled contexts before `failOpen`, rune-boundary error truncation, `enforcer.go` float64 clamp before `int(...)` & selective `markWarned` pruning, `notification_deliveries` composite tenant FKs, `consumers.go` keeping `outMsg.ID = env.EventID`, `PollDeviceAuth` honoring `Retry-After`, preserving `listErr` in `verifyRemoteAPIKey`, aligning `whoami` `includePolicyDB`, strict reverse `seq_num` check on remote step reports.
- **Infra/Observability:** Prometheus scrape config targeting internal `:9091` endpoints, container healthchecks on `mailpit`/`jaeger`/`prometheus`/`grafana`, removing unused `keystore_db` from `scripts/init-dbs.sql`.

### Task 15: Human-in-the-Loop Approvals (`proto/approval/v1`, `pkg/db/approval`)

**Files:**
- Create: `pkg/db/approval/` (`migrations/`, `queries/`, `sqlc.yaml`, `db.go`, `sqlc/*`)
- Create: `proto/approval/v1/approval.proto`; Generate: `gen/approval/v1/*`
- Create: `pkg/service/approval.go`, `pkg/handler/approval.go`
- Modify: `pkg/policy/policy.go`, `pkg/service/intercept.go`, `pkg/mcp/remote.go`, `pkg/workerjobs/consumers.go`, `cmd/monitoring/main.go`

**Interfaces:**
- Consumes: `pkg/events`, `pkg/notify`, `pkg/billing` (`allow_approvals` plan flag)
- Produces:
  - `policy.RequireApproval` classification (`REQUIRE_APPROVAL`)
  - `approval.v1.ApprovalService` (`RequestAndWatchApproval` server-streaming, `ListPendingApprovals`, `DecideApproval`)
  - Action status `APPROVAL_PENDING`

- [ ] **Step 1: Add `REQUIRE_APPROVAL` classification to `pkg/policy/policy.go`**

  Add `RequireApproval Classification = "REQUIRE_APPROVAL"` and allow rules to classify tool calls as `REQUIRE_APPROVAL`.

- [ ] **Step 2: Create `approval_db` schema, queries, proto, and regenerate**

  Create `approval_requests` (`id`, `org_id`, `run_id`, `client_request_id`, `tool_name`, `arguments_json`, `status` — `PENDING`/`APPROVED`/`DENIED`/`EXPIRED`, `decided_by`, `decision_note`, `expires_at`, `UNIQUE (run_id, client_request_id)`). Define `proto/approval/v1/approval.proto` and run `make generate`.

- [ ] **Step 3: Implement `ApprovalService`, streaming `ApprovalHandler`, and proxy integration**

  Implement idempotent `RequestAndWatchApproval` (flushing initial `PENDING` frame, clearing HTTP `WriteTimeout` like `WatchRun`, listening on NATS/DB for resolution up to `approval_timeout` default 5m, fail-closed `BLOCKED` on timeout/denial). Emit `agent.events.approval.requested` for Slack/Dashboard notifications. In `InterceptCall` / `mcp.RemoteInterceptor`, execute approved calls directly without requiring a reversible before-state snapshot (best-effort snapshot after approval if supported); in zero-server SQLite mode, fail closed (`BLOCKED`).

- [ ] **Step 4: Verify**

  Run: `make generate && make format && make lint && make build`
  Expected: Exit 0; `0 issues.`.

---

### Task 16: S3 / Cloudflare R2 Large Snapshot Offload (`pkg/storage`)

**Files:**
- Create: `pkg/storage/storage.go`, `pkg/storage/s3.go`
- Modify: `pkg/service/intercept.go`, `pkg/service/journal.go`, `pkg/service/rollback.go`, `pkg/workerjobs/cron.go`, `pkg/bootstrap/bootstrap.go`, `.env.example`

**Interfaces:**
- Produces:
  - `storage.BlobStore` (`Put(ctx, key, data)`, `Get(ctx, key)`, `Delete(ctx, key)`) + S3/R2/MinIO implementation (no-op / inline JSONB when `S3_BUCKET` is unset)

- [ ] **Step 1: Implement `pkg/storage` S3-compatible compressed blob store**

  Compress payloads exceeding `SNAPSHOT_OFFLOAD_THRESHOLD_BYTES` (default `65536`) with zstd/gzip, upload to `s3://<bucket>/<org_id>/<run_id>/<action_id>/<field>.zst`, and store compact JSON pointer `{"$blob_ref":"...","encoding":"gzip","bytes":...}` in `journal_db`.

- [ ] **Step 2: Integrate transparent hydration & retention GC**

  Hydrate `$blob_ref` pointers transparently in `ListActions` and `RollbackRun`/`RollbackToSeq`, and delete offloaded S3 objects inside `cmd/worker`'s hourly Retention Pruner before clearing `journal_db` snapshot columns.

- [ ] **Step 3: Verify**

  Run: `go mod tidy && make format && make lint && make build`
  Expected: Exit 0; `0 issues.`.

---

### Task 17: Compliance Audit Exports & SIEM Streaming (`pkg/export`)

**Files:**
- Create: `pkg/export/export.go`
- Modify: `proto/journal/v1/journal.proto`; Regenerate: `gen/journal/v1/*`
- Modify: `pkg/service/journal.go`, `pkg/handler/journal.go`, `pkg/workerjobs/consumers.go`

**Interfaces:**
- Consumes: `pkg/storage`, `pkg/events`, `pkg/notify`
- Produces:
  - `RunService.CreateAuditExport` & `RunService.GetAuditExport` RPCs (additive, non-breaking)
  - Async CSV/JSON audit bundle generation in `cmd/worker` with expiring signed download URLs + optional SIEM webhook sink

- [ ] **Step 1: Add additive export RPCs to `proto/journal/v1/journal.proto` and regenerate**

  Add `CreateAuditExport` (date range, format `CSV`/`JSON`) and `GetAuditExport` (status + signed URL) to `RunService`. Run `make generate`.

- [ ] **Step 2: Implement `pkg/export/export.go` and worker consumer**

  Stream tenant runs and actions into CSV or NDJSON archives via `cmd/worker`, upload to `storage.BlobStore` with expiring presigned URLs, and forward `AGENT_EVENTS` to configured SIEM webhook channels.

- [ ] **Step 3: Final Verification**

  Run: `make generate && make format && make lint && make build`
  Expected: Exit 0; `0 issues.`; `bin/monitoring`, `bin/agent-undo`, and `bin/worker` all compile cleanly.
