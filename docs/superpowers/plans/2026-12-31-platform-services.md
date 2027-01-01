# Open-Core & SaaS Platform Services Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Evolve `monitoring` / `agent-undo` across three clean waves into an open-core SaaS control plane: (Wave 1) zero-server local SQLite OSS CLI + embedded auto-migrations, (Wave 2) self-contained Auth, isolated `KeystoreService` (`keystore_db`), environment-scoped & blast-radius policies, `BulkRollbackRuns`, low-latency `--server` Connect-Go ingest with DB-backed rollback leases, NATS JetStream `cmd/worker`, Notifications/Email + Slack OAuth v2, Human-in-the-Loop Slack & Dashboard Approvals (`approval_db` + `POST /webhooks/slack/interactions`), pluggable Stripe Billing (Free / Pro \$79 / Team \$249), Redis caching/rate-limiting, and OTel/Prometheus observability, and (Wave 3) S3/R2 snapshot & inverse-plan offload and compliance audit exports.

**Architecture:** One Go repository with strict database-per-service isolation (`policy_db`, `journal_db`, `auth_db`, `keystore_db`, `notification_db`, `billing_db`, `approval_db`, plus embedded local SQLite), proto-first Buf + Connect-Go contracts, and three focused binaries: `cmd/agent-undo` (OSS CLI + MCP proxy), `cmd/monitoring` (Connect-Go control-plane API server + Slack/Stripe webhooks + Slack OAuth v2 + in-process `KeystoreService` ready to extract to `cmd/keystore` in Year 2), and `cmd/worker` (NATS JetStream async consumers + advisory-locked cron jobs).

**Tech Stack:** Go `1.27.2`, `chi/v5`, `connectrpc.com/connect`, `buf`, `pgx/v5`, `sqlc`, `goose/v3` (`//go:embed`), `aarondl/null/v9`, `modernc.org/sqlite`, `golang.org/x/crypto/argon2`, `github.com/nats-io/nats.go`, `github.com/redis/go-redis/v9`, `go.opentelemetry.io/otel`, `github.com/prometheus/client_golang`, `kiri` Compose profiles (`postgres:19-alpine`, `nats:2.11-alpine`, `redis:8-alpine`, `axllent/mailpit`, `jaeger`, `prometheus`, `grafana`).

**Spec:** [docs/superpowers/specs/2026-12-31-platform-services-design.md](../specs/2026-12-31-platform-services-design.md)  
**Master Roadmap:** [docs/superpowers/specs/2026-12-31-saas-roadmap-design.md](../specs/2026-12-31-saas-roadmap-design.md)

## Global Constraints

- Preserve Go `1.27.2` in `go.mod`, the `pkg/` layout, and `AGENTS.md` resource/error/logging conventions.
- Never hand-edit generated code under `pkg/db/*/sqlc/` or `gen/`; always regenerate via `make generate`.
- Never add, write, run, propose, or plan tests unless explicitly requested (per `AGENTS.md`). Verify every task with `make generate` (when schemas/queries/protos change), `go mod tidy` (when dependencies change), `make format`, `make lint`, and `make build`.
- All `slog` calls must use typed attributes (`slog.String`, `slog.Int`, `slog.Any`, etc.), `*Context` methods whenever a `context.Context` is in scope, `snake_case` keys, and lowercase messages except proper nouns.
- Preserve zero breaking changes to existing `policy.v1.PolicyService` and `journal.v1.RunService` Protobuf contracts (all new fields/RPCs must be strictly additive with safe defaults such as `environment = "default"`).
- Preserve `os.Stderr`-only logging from line 1 of `cmd/agent-undo/main.go` across all storage/transport modes (SQLite, `--server`, direct Postgres).
- Enforce database-per-service isolation: no cross-database SQL joins; domains interact only via Go interfaces, Connect-Go RPCs, or `pkg/events` messages.
- Keep `BILLING_ENABLED=false` (default) runnable with zero Stripe keys, zero `billing_db`, and `NoopQuotaEnforcer`; keep `NATS_URL` and `REDIS_URL` optional with clean in-process fallbacks.
- Keep `.env.example`, `compose.yaml` (`kiri`, Postgres on `127.0.0.1:5433:5432`, volume `monitoring-postgres-data`), and `Makefile` (`DOCKER ?= kiri`, `CLI_NAME ?= agent-undo`) in sync with all `Config` fields and binaries.

## Review Focus

1. **Multi-tenant server-side isolation & keystore hygiene (`AUTH_MODE=enforced`):** Verify `cmd/monitoring` never executes host `filesystem` writes or reads `os.Getenv` for customer secrets unless `ALLOW_SERVER_LOCAL_ADAPTERS=true`, resolves all per-org credentials exclusively via `KeystoreService` (`keystore_db` envelope encryption + `secret_access_logs`), never logs or returns plaintext secrets/API keys/Argon2id hashes, and blocks SSRF targets (loopback, RFC1918, `169.254.169.254`) unless `ALLOW_PRIVATE_WEBHOOKS=true`.
2. **Slack interactive webhook security & multi-replica consistency:** Verify `POST /webhooks/slack/interactions` rejects invalid HMAC signatures and timestamps older than 5 minutes, validates `payload.team.id` against `slack_installations.team_id` for the request's `org_id`, enforces `slack_user_links` + `auth_db` RBAC whenever `approver_roles` is non-empty, handles concurrent double-clicks atomically via `UNIQUE (request_id, reviewer_id)`, and wakes streams across replicas via `pkg/events`.
3. **Never lose write audit logs or block rollbacks under quota or latency optimizations:** Verify async `READ_ONLY` buffering in `agent-undo --server` flushes before `CompleteRun`, mutating calls remain synchronous and fail closed (`BLOCKED`) when the server is unreachable, hard monthly quotas gate only at `StartRun`, and rollbacks (`RollbackRun`, `RollbackToSeq`, `BulkRollbackRuns`, `BeginRollback`) are never blocked by quota.
4. **Multi-replica rollback lease & approved-action rollback safety:** Verify local rollback write-back uses DB-backed 2-minute leases (`rollback_lease_token` + `rollback_lease_expires_at`) rather than pinned session advisory locks, and verify approved actions with an `inverse_plan_json` roll back normally while approved non-reversible actions (`inverse_plan_json IS NULL`) report `SKIPPED_NON_REVERSIBLE_APPROVED` without forcing `PARTIAL_ROLLBACK`.
5. **Streaming timeout safety & clean OSS fallbacks:** Verify `ApprovalService.RequestAndWatchApproval` clears HTTP `WriteTimeout` via `http.NewResponseController`, flushes initial `PENDING` frames, and is idempotent by `(run_id, client_request_id)`. Verify headless local SQLite mode fails closed (`BLOCKED`) on `REQUIRE_APPROVAL`, and omitting `NATS_URL` / `REDIS_URL` / `BILLING_ENABLED` / `S3_BUCKET` degrades cleanly.

---

## File Structure

### Wave 1 — Open-Source Zero-Server & Self-Host Foundation (Stage 1)
- Create: `pkg/db/migrate/migrate.go` — embedded `//go:embed` `goose` migration runner for Postgres domains and SQLite.
- Modify: `pkg/db/policy/db.go`, `pkg/db/journal/db.go`, `scripts/init-dbs.sql`, `pkg/bootstrap/bootstrap.go`, `cmd/monitoring/main.go`, `compose.yaml`, `.env.example` — export embedded migrations, add `AUTO_MIGRATE`, and create all 7 service DBs (`policy_db`, `journal_db`, `auth_db`, `keystore_db`, `notification_db`, `billing_db`, `approval_db`).
- Create: `pkg/db/sqlite/db.go`, `pkg/db/sqlite/policy.go`, `pkg/db/sqlite/journal.go`, `pkg/db/sqlite/migrations/20261231000001_init.sql` — pure-Go SQLite backend implementing `service.PolicyRepository` and `service.JournalRepository`.
- Modify: `cmd/agent-undo/main.go` — default to zero-server SQLite (`~/.local/share/agent-undo/undo.db`), add `agent-undo init`.
- Create: `LICENSE`, `README.md`, `.goreleaser.yaml` — OSS quickstart, MCP snippets, cross-platform binary releases.

### Wave 2 — Auth, Keystore, Low-Latency Ingest, Approvals, & SaaS Control Plane (Stage 2)
- Create: `pkg/db/auth/` (`migrations/`, `queries/`, `sqlc.yaml`, `db.go`, `sqlc/*`), `proto/auth/v1/auth.proto`, `gen/auth/v1/*`, `pkg/service/auth.go`, `pkg/handler/auth.go`, `pkg/middleware/auth.go`.
- Create: `pkg/db/keystore/` (`migrations/`, `queries/`, `sqlc.yaml`, `db.go`, `sqlc/*`), `proto/keystore/v1/keystore.proto`, `gen/keystore/v1/*`, `pkg/keystore/crypto.go`, `pkg/keystore/resolver.go`, `pkg/service/keystore.go`, `pkg/handler/keystore.go`, `pkg/netutil/ssrf.go`.
- Modify: `pkg/db/policy/` (migration `environment` PK), `pkg/db/journal/` (migration `environment`, `rollback_lease_token`, `rollback_lease_expires_at`, `approved_by`, `approval_ref`, `snapshots_pruned_at`), `proto/policy/v1/policy.proto`, `proto/journal/v1/journal.proto`, `pkg/policy/policy.go`, `pkg/policy/rules.go`, `pkg/adapter/rest.go`, `pkg/service/policy.go`, `pkg/service/intercept.go`, `pkg/service/rollback.go`, `pkg/service/journal.go`, `pkg/handler/policy.go`, `pkg/handler/journal.go`.
- Create: `proto/ingest/v1/ingest.proto`, `gen/ingest/v1/*`, `pkg/handler/ingest.go`, `pkg/mcp/remote.go`; Modify: `cmd/agent-undo/main.go`.
- Create: `pkg/events/events.go`, `pkg/events/nats.go`, `pkg/events/memory.go`, `pkg/ratelimit/ratelimit.go`, `pkg/ratelimit/redis.go`, `pkg/ratelimit/memory.go`, `pkg/middleware/ratelimit.go`.
- Create: `pkg/db/notification/` (`migrations/`, `queries/`, `sqlc.yaml`, `db.go`, `sqlc/*`), `proto/notification/v1/notification.proto`, `gen/notification/v1/*`, `pkg/email/email.go`, `pkg/email/smtp.go`, `pkg/email/resend.go`, `pkg/email/templates.go`, `pkg/notify/notify.go`, `pkg/notify/webhook.go`, `pkg/notify/chat.go`, `pkg/service/notification.go`, `pkg/handler/notification.go`, `pkg/handler/slack_oauth.go`.
- Create: `pkg/db/approval/` (`migrations/`, `queries/`, `sqlc.yaml`, `db.go`, `sqlc/*`), `proto/approval/v1/approval.proto`, `gen/approval/v1/*`, `pkg/service/approval.go`, `pkg/handler/approval.go`, `pkg/handler/slack_interactions.go`.
- Create: `pkg/db/billing/` (`migrations/`, `queries/`, `sqlc.yaml`, `db.go`, `sqlc/*`), `proto/billing/v1/billing.proto`, `gen/billing/v1/*`, `pkg/billing/enforcer.go`, `pkg/billing/stripe.go`, `pkg/service/billing.go`, `pkg/handler/billing.go`.
- Create: `pkg/db/journal/migrations/20261231000002_add_snapshots_pruned_at.sql`, `20261231000003_create_rollback_leases.sql`; Modify: `pkg/db/journal/queries/actions.sql`, Create `leases.sql` — retention pruning & multi-replica rollback leases.
- Create: `cmd/worker/main.go`, `pkg/workerjobs/consumers.go`, `pkg/workerjobs/cron.go` — NATS JetStream consumers & scheduled jobs.
- Create: `pkg/telemetry/telemetry.go` — OTel tracing & Prometheus `/metrics`.
- Create: `pkg/middleware/internal_auth.go`, `pkg/gateway/*`, `cmd/gateway/main.go`, `cmd/auth/main.go`, `cmd/policy/main.go`, `cmd/journal/main.go`, `cmd/notification/main.go`, `cmd/billing/main.go`; Modify: `pkg/bootstrap/bootstrap.go`, `proto/auth/v1/auth.proto`, `proto/billing/v1/billing.proto`, `proto/policy/v1/policy.proto`, `pkg/db/auth/*`, `pkg/service/auth.go`, `pkg/handler/auth.go`, `cmd/agent-undo/main.go`, `Dockerfile`, `Makefile`, `compose.yaml`, `.env.example`, `README.md`; Create: `scripts/install-cli.sh`, `scripts/install-server.sh` — strict 1-binary-per-DB split, frontend-secure Go API gateway, CLI device-code login, and `curl | sh` installers.

### Wave 3 — Scale Storage & Compliance Exports (Stage 4 — Executed After Stage 3 Connectors)
- Create: `pkg/storage/storage.go`, `pkg/storage/s3.go`; Modify: `proto/journal/v1/journal.proto`, `pkg/service/intercept.go`, `pkg/service/journal.go`, `pkg/service/rollback.go`, `pkg/handler/journal.go`, `pkg/workerjobs/cron.go`.
- Create: `pkg/export/export.go`; Modify: `proto/journal/v1/journal.proto`, `pkg/service/journal.go`, `pkg/handler/journal.go`, `pkg/workerjobs/consumers.go`.

---

## Wave 1: Open-Source Zero-Server & Self-Host Foundation (Stage 1)

### Task 1: Embedded Auto-Migrations (`pkg/db/migrate`) & Database Init

**Files:**
- Create: `pkg/db/migrate/migrate.go`
- Modify: `pkg/db/policy/db.go`, `pkg/db/journal/db.go`, `scripts/init-dbs.sql`
- Modify: `pkg/bootstrap/bootstrap.go`, `cmd/monitoring/main.go`, `compose.yaml`, `.env.example`

**Interfaces:**
- Produces:
  - `migrate.UpPostgres(ctx context.Context, dsn string, migrations fs.FS, dir string) error`
  - `migrate.UpSQLite(ctx context.Context, db *sql.DB, migrations fs.FS, dir string) error`
  - `policy.Migrations embed.FS` and `journal.Migrations embed.FS`

- [ ] **Step 1: Export embedded migration filesystems from `pkg/db/policy` and `pkg/db/journal`**

  Add `//go:embed migrations/*.sql` (`var Migrations embed.FS`) in `pkg/db/policy/db.go` and `pkg/db/journal/db.go`.

- [ ] **Step 2: Implement `pkg/db/migrate/migrate.go`**

  Use `goose.NewProvider` (`github.com/pressly/goose/v3`) with the embedded `fs.FS` and `pgx/v5/stdlib` for Postgres, plus `goose.DialectSQLite3` for SQLite. Log applied versions via `slog.InfoContext`.

- [ ] **Step 3: Wire `AUTO_MIGRATE` and expand `scripts/init-dbs.sql`**

  Add `AutoMigrate bool` (`env:"AUTO_MIGRATE,default=false"`) to `bootstrap.Config`, enable `AUTO_MIGRATE: "true"` in `compose.yaml` `app` service, sync `.env.example`, and call `migrate.UpPostgres` at `cmd/monitoring` startup when `AutoMigrate` is true. Add `auth_db`, `keystore_db`, `notification_db`, `billing_db`, and `approval_db` creation statements to `scripts/init-dbs.sql`.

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

  Create parent directories (`0o700`), open `modernc.org/sqlite` with `PRAGMA journal_mode=WAL`, `PRAGMA foreign_keys=ON`, `PRAGMA busy_timeout=5000`, `SetMaxOpenConns(1)`, run `migrate.UpSQLite`, and implement `TryAdvisoryLock(ctx, key int64)` using an in-process mutex map plus an `advisory_locks` table (or `flock` sidecar lock file) so cross-process CLI rollbacks cannot collide.

- [ ] **Step 3: Implement `PolicyRepository` (`policy.go`) and `JournalRepository` (`journal.go`)**

  Translate `pgtype.UUID` ↔ canonical UUID strings and `sql.ErrNoRows` → `pgx.ErrNoRows` (so `db.IsNotFound` works identically), implement `InTx` with transaction-scoped queriers, and implement every `policysqlc.Querier` and `journalsqlc.Querier` method identically to Postgres.

- [ ] **Step 4: Verify**

  Run: `go mod tidy && make format && make lint && make build`
  Expected: Exit 0; `0 issues.`.

---

### Task 3: Zero-Server SQLite Default in `cmd/agent-undo`, `agent-undo init`, & OSS Release Files

**Files:**
- Modify: `cmd/agent-undo/main.go`, `pkg/bootstrap/bootstrap.go`, `.env.example`
- Create: `LICENSE`, `README.md`, `.goreleaser.yaml`

**Interfaces:**
- Consumes: `pkg/db/sqlite` (`sqlite.Open`), `pkg/policy`
- Produces:
  - `agent-undo` default local SQLite path `~/.local/share/agent-undo/undo.db` (`--db` / `AGENT_UNDO_DB_PATH`) when no Postgres URL is set
  - `agent-undo init [--policy ./policy.json]` generating starter fail-closed config + MCP client setup snippets

- [ ] **Step 1: Add SQLite default backend selection to `cmd/agent-undo/main.go`**

  Add `AgentUndoDBPath string` (`env:"AGENT_UNDO_DB_PATH"`) to `bootstrap.Config` and `--db` flag to `proxy`/`runs`/`inspect`/`rollback`. When neither `JOURNAL_DATABASE_URL` nor `DATABASE_URL` is set, open `sqlite.Open(ctx, resolvedDBPath)` and wire `PolicyService` + `JournalService` directly against `*sqlite.Store`.

- [ ] **Step 2: Implement `agent-undo init` subcommand**

  Write a safe fail-closed `./policy.json` (scoped to `allowed_roots: ["."]`) if not already present, and print copy-paste MCP JSON configs for Claude Code, Claude Desktop, and Cursor to `os.Stdout`.

- [ ] **Step 3: Add `LICENSE`, `README.md`, and `.goreleaser.yaml`**

  Add Apache-2.0 `LICENSE`, a 60-second local SQLite + self-hosted quickstart `README.md`, and `.goreleaser.yaml` building `agent-undo` for Linux/macOS/Windows (`CGO_ENABLED=0`).

- [ ] **Step 4: Verify**

  Run: `make format && make lint && make build`
  Expected: Exit 0; `./bin/agent-undo --help` lists `init`, `proxy`, `runs`, `inspect`, `rollback`.

---

## Wave 2: Auth, Keystore, Low-Latency Ingest, Approvals, & SaaS Control Plane (Stage 2)

### Task 4: Auth Database (`pkg/db/auth`), Protobuf (`proto/auth/v1`), & `AuthService`

**Files:**
- Create: `pkg/db/auth/migrations/20261231000001_create_auth.sql`, `pkg/db/auth/queries/auth.sql`, `pkg/db/auth/sqlc.yaml`, `pkg/db/auth/db.go`
- Generate: `pkg/db/auth/sqlc/*`, `gen/auth/v1/*`
- Create: `proto/auth/v1/auth.proto`, `pkg/service/auth.go`, `pkg/handler/auth.go`, `pkg/middleware/auth.go`
- Modify: `pkg/handler/handler.go`

**Interfaces:**
- Consumes: `pkg/db`, `pkg/db/migrate`, `pkg/apperr`, `golang.org/x/crypto/argon2`
- Produces:
  - `authdb.DB` (`New`, `Close`, `Ping`, `InTx`, `Migrations`, embedded `*authsqlc.Queries`)
  - `service.AuthPrincipal` (`UserID`, `OrgID`, `Environment`, `Role`, `Scopes`, `AuthMethod`)
  - `service.AuthService` (`Register`, `Login`, `RefreshToken`, `Logout`, `OAuthCallback`, `VerifyEmail`, `CreateOrg`, `ListOrgs`, `InviteMember`, `AcceptInvitation`, `UpdateMemberRole`, `RemoveMember`, `CreateAPIKey`, `ListAPIKeys`, `RevokeAPIKey`, `AuthenticateBearer`, `GetMembershipRole`, `BootstrapAdmin`)
  - `middleware.AuthInterceptor(auth Authenticator, mode AuthMode, defaultTenantID string)` + `middleware.PrincipalFromContext(ctx)`
  - `handler.NewAuthHandler(svc AuthService)`

- [ ] **Step 1: Create `auth_db` migration, queries, `sqlc.yaml`, and `pkg/db/auth/db.go`**

  Define `users`, `organizations`, `memberships` (`OWNER`, `ADMIN`, `DEVELOPER`, `AUDITOR`), `invitations`, `sessions`, `oauth_accounts`, and `api_keys` (including `environment TEXT NOT NULL DEFAULT 'default'`, `key_prefix`, `key_hash` SHA-256 UNIQUE, `scopes TEXT[]`, `revoked_at`, `expires_at`). Export `//go:embed migrations/*.sql`.

- [ ] **Step 2: Define `proto/auth/v1/auth.proto` and regenerate**

  Define `auth.v1.AuthService` RPCs for registration/login/refresh/logout, OAuth callback, email verification, org & member RBAC management, and environment-scoped API key CRUD (returning plaintext `au_live_...` key only in `CreateAPIKeyResponse`). Run `make generate`.

- [ ] **Step 3: Implement `service.AuthService`, `handler.AuthHandler`, and `middleware.AuthInterceptor`**

  Implement Argon2id password hashing, user-scoped signed JWTs (15m TTL) + rotating 30d refresh tokens, `au_live_<32-byte-base62>` SHA-256 API keys carrying `environment`, `ALLOW_SIGNUP` + `BootstrapAdmin`, verified-email-only OAuth auto-linking, `AUTH_MODE=enforced|disabled`, and per-RPC RBAC enforcement (`AUDITOR` read-only, `DEVELOPER` proxy/inspect/rollback, `ADMIN`/`OWNER` policy/keystore/members/billing). Update `resolveTenantID` in `pkg/handler/handler.go` to prefer `AuthPrincipal.OrgID`.

- [ ] **Step 4: Verify**

  Run: `make generate && go mod tidy && make format && make lint && make build`
  Expected: Exit 0; `0 issues.`.

---

### Task 5: Isolated Keystore Service (`pkg/db/keystore`, `pkg/keystore`, `proto/keystore/v1`) & SSRF Hardening

**Files:**
- Create: `pkg/db/keystore/migrations/20261231000001_create_keystore.sql`, `pkg/db/keystore/queries/secrets.sql`, `pkg/db/keystore/sqlc.yaml`, `pkg/db/keystore/db.go`
- Generate: `pkg/db/keystore/sqlc/*`, `gen/keystore/v1/*`
- Create: `proto/keystore/v1/keystore.proto`, `pkg/keystore/crypto.go`, `pkg/keystore/resolver.go`, `pkg/service/keystore.go`, `pkg/handler/keystore.go`, `pkg/netutil/ssrf.go`
- Modify: `pkg/adapter/adapter.go`, `pkg/adapter/rest.go`, `pkg/service/rollback.go`

**Interfaces:**
- Consumes: `pkg/db`, `pkg/db/migrate`, `pkg/apperr`, `pkg/middleware`
- Produces:
  - `keystoredb.DB` (`New`, `Close`, `Ping`, `InTx`, `Migrations`, embedded `*keystoresqlc.Queries`)
  - `keystore.MasterKeyProvider` (`Wrap(ctx, dek) (wrapped []byte, version int, err error)`, `Unwrap(ctx, wrapped []byte, version int) ([]byte, error)`) + env-backed `KEYSTORE_MASTER_KEY` implementation
  - `service.KeystoreService` (`PutSecret`, `RotateSecret`, `ListSecrets`, `DeleteSecret`, `ResolveSecret`, `ListSecretAccessLogs`)
  - `adapter.SecretResolver` (`Resolve(ctx context.Context, name string) (string, error)` using tenant/environment from `ctx`) + `keystore.NewSecretResolver(svc)` + `adapter.EnvSecretResolver`
  - `netutil.NewSSRFProtectedHTTPClient(allowPrivate bool) *http.Client` and `netutil.SSRFCheckedDialContext(allowPrivate bool)`
  - Rollback step status `SKIPPED_CLIENT_ONLY` when multi-tenant server skips host `filesystem` or local-only `postgres` actions

- [ ] **Step 1: Create `keystore_db` schema, queries, proto, and regenerate**

  Create `secrets` (`id`, `org_id`, `name`, `environment`, `kind` — `CONNECTOR`/`WEBHOOK`/`SLACK_BOT`/`NOTIFICATION`, `key_version`, `wrapped_dek`, `ciphertext`, `nonce`, `created_by`, `updated_at`, `revoked_at`, `UNIQUE (org_id, environment, name)`) and `secret_access_logs` (`id`, `org_id`, `secret_id`, `actor_type`, `actor_id`, `action`, `purpose`, `created_at`). Define `proto/keystore/v1/keystore.proto` (`PutSecret`, `RotateSecret`, `ListSecrets`, `DeleteSecret`, `ListSecretAccessLogs` — never returning plaintext values) and run `make generate`.

- [ ] **Step 2: Implement envelope encryption (`pkg/keystore`), `KeystoreService`, and `KeystoreHandler`**

  Encrypt each secret with a fresh 256-bit random DEK via AES-256-GCM using `org_id:environment:name` as AAD; wrap the DEK via `MasterKeyProvider` (`KEYSTORE_MASTER_KEY`). Write an immutable `secret_access_logs` row on every `CREATE`, `ROTATE`, `DECRYPT`, and `DELETE`. Restrict RPCs to `ADMIN`/`OWNER`.

- [ ] **Step 3: Implement `pkg/netutil/ssrf.go` and harden multi-tenant server-side adapters**

  Reject loopback, link-local (`169.254.0.0/16`, `fe80::/10`), and RFC1918 private ranges in `DialContext` unless `allowPrivate` is true. Add optional `SecretRef` alongside `AuthEnv` on `policy.RESTAdapterConfig` and wire `adapter.SecretResolver` into `REST`. When `AUTH_MODE=enforced` and `ALLOW_SERVER_LOCAL_ADAPTERS=false`, wire `cmd/monitoring` adapters strictly with SSRF-protected clients + `KeystoreService` `SecretResolver` (never calling `os.Getenv`), and skip client-local `filesystem` / unconfigured-DSN `postgres` actions with `SKIPPED_CLIENT_ONLY` during cloud rollback.

- [ ] **Step 4: Verify**

  Run: `make generate && make format && make lint && make build`
  Expected: Exit 0; `0 issues.`.

---

### Task 6: Environment-Specific Policies, Blast-Radius Rules, & `BulkRollbackRuns`

**Files:**
- Create: `pkg/db/policy/migrations/20261231000002_add_policy_environment.sql`
- Create: `pkg/db/journal/migrations/20261231000002_add_env_leases_approvals_pruning.sql`
- Modify: `pkg/db/policy/queries/policies.sql`, `pkg/db/journal/queries/runs.sql`, `pkg/db/journal/queries/actions.sql`
- Modify: `pkg/db/sqlite/migrations/20261231000001_init.sql`, `pkg/db/sqlite/policy.go`, `pkg/db/sqlite/journal.go`
- Modify: `proto/policy/v1/policy.proto`, `proto/journal/v1/journal.proto`
- Regenerate: `pkg/db/policy/sqlc/*`, `pkg/db/journal/sqlc/*`, `gen/policy/v1/*`, `gen/journal/v1/*`
- Modify: `pkg/policy/policy.go`, `pkg/policy/rules.go`, `pkg/service/policy.go`, `pkg/service/intercept.go`, `pkg/service/rollback.go`, `pkg/service/journal.go`, `pkg/handler/policy.go`, `pkg/handler/journal.go`

**Interfaces:**
- Consumes: `pkg/policy`, `pkg/db/policy`, `pkg/db/journal`
- Produces:
  - `policy.RequireApproval Classification = "REQUIRE_APPROVAL"`
  - `policy.BlastRadiusConfig` (`MaxWritesPerRun int`, `OnLimitExceeded string` — `"BLOCK"` | `"REQUIRE_APPROVAL"`)
  - Extended `policy.Rule` (`RequiredApprovals int`, `ApprovalChannelID string`, `ApproverRoles []string`)
  - Environment-scoped `PolicyService` (`GetPolicy`, `UpdatePolicy`, `TestPolicy`, `ListPolicyVersions`, `ActiveEngineForEnv(ctx, tenantID, env)`)
  - `JournalService.BulkRollbackRuns(ctx, tenantID, runIDs)` & `RunService.BulkRollbackRuns` (max 25 runs, reverse chronological `created_at` order)
  - `journal_db.runs` columns: `environment`, `rollback_lease_token`, `rollback_lease_expires_at`; `journal_db.actions` columns: `approved_by`, `approval_ref`, `snapshots_pruned_at`

- [ ] **Step 1: Add `policy_db` & `journal_db` migrations and update SQLite schema + sqlc queries**

  Migrate `policy_db.policies` PK to `(tenant_id, environment)` (default `'default'`) and add `environment` to `policy_versions`. Add `environment`, `rollback_lease_token`, `rollback_lease_expires_at` to `journal_db.runs`, and `approved_by`, `approval_ref`, `snapshots_pruned_at` to `journal_db.actions`. Add `CountRunWrites`, `AcquireRollbackLease`, `RenewRollbackLease`, `ReleaseRollbackLease`, and `PruneExpiredActionSnapshots` queries. Update `ListRollbackCandidates` to include `classification IN ('REVERSIBLE', 'REQUIRE_APPROVAL') AND inverse_plan_json IS NOT NULL` (plus `classification = 'REVERSIBLE' AND inverse_plan_json IS NULL`). Keep `pkg/db/sqlite` in lockstep.

- [ ] **Step 2: Add additive fields & `BulkRollbackRuns` to `policy.proto` / `journal.proto` and regenerate**

  Add optional `string environment` to `PolicyService` and `RunService.ListRuns`, optional `approved_by`, `approval_ref`, `snapshots_pruned_at` to `journal.v1.Action`, and `BulkRollbackRuns` RPC to `RunService`. Run `make generate`.

- [ ] **Step 3: Implement `BlastRadiusConfig`, `RequireApproval`, environment scoping, and `BulkRollbackRuns`**

  Extend `pkg/policy` validation and classification (`RequireApproval`, `BlastRadius`, rule routing fields). Enforce `MaxWritesPerRun` in `JournalService.InterceptCall` before forwarding mutating calls. Update `RollbackRun`/`RollbackToSeq` to check DB rollback leases, report `SKIPPED_NON_REVERSIBLE_APPROVED` cleanly without forcing `PARTIAL_ROLLBACK`, and implement `BulkRollbackRuns` (bounded to 25 run IDs).

- [ ] **Step 4: Verify**

  Run: `make generate && make format && make lint && make build`
  Expected: Exit 0; `0 issues.`.

---

### Task 7: Low-Latency Remote Ingest Service (`proto/ingest/v1`) & `agent-undo --server` Mode

**Files:**
- Create: `proto/ingest/v1/ingest.proto`, `pkg/handler/ingest.go`, `pkg/mcp/remote.go`
- Generate: `gen/ingest/v1/*`
- Modify: `pkg/service/rollback.go`, `pkg/service/journal.go`, `cmd/agent-undo/main.go`

**Interfaces:**
- Consumes: `gen/ingest/v1/ingestv1connect`, `gen/journal/v1/journalv1connect`, `service.JournalService`, `service.PolicyService`, `pkg/middleware`
- Produces:
  - `ingest.v1.IngestService` (`GetEffectivePolicy`, `StartRun`, `RecordAction`, `CompleteRun`, `BeginRollback`, `ReportRollbackStep`, `FinishRollback`)
  - `mcp.NewRemoteInterceptor(serverURL, apiKey string, client *http.Client, localAdapters *adapter.Registry)` with local 15s TTL / `if_none_match_version` policy cache and bounded async `READ_ONLY` ingest buffer
  - `agent-undo --server <url> --api-key <key>` across `proxy`, `runs`, `inspect`, and `rollback`

- [ ] **Step 1: Define `proto/ingest/v1/ingest.proto` and regenerate**

  Define `GetEffectivePolicy` (with `if_none_match_version` and `environment`), `StartRun`, `RecordAction`, `CompleteRun`, and lease-backed rollback write-back RPCs (`BeginRollback` returning `lease_token` + ordered candidates, `ReportRollbackStep` renewing lease, `FinishRollback` releasing lease). Run `make generate`.

- [ ] **Step 2: Implement lease-backed server rollback coordination & `pkg/handler/ingest.go`**

  Add `RecordRemoteAction`, `BeginRemoteRollback`, `ReportRemoteRollbackStep`, and `FinishRemoteRollback` on `JournalService` backed by the 2-minute DB lease (`journal_db.runs`). Attach `X-AgentUndo-Policy-Version` response header on `StartRun` and `RecordAction` so clients detect policy updates without polling. Expose via `IngestHandler` requiring `proxy:write` / `runs:rollback` scopes.

- [ ] **Step 3: Implement low-latency `pkg/mcp/remote.go` and wire `--server` in `cmd/agent-undo/main.go`**

  Cache active `policy.Config` locally for 15s using `if_none_match_version` (invalidating immediately when `X-AgentUndo-Policy-Version` changes) for `<1ms` local policy evaluation. Buffer `READ_ONLY` `RecordAction` calls asynchronously (flushing synchronously before `CompleteRun`), while keeping mutating calls strictly synchronous and fail-closed (`BLOCKED` if server unreachable). Wire `agent-undo runs`/`inspect` to `RunService` and `agent-undo rollback --server` to `BeginRollback` → local `ExecuteRollback` → `ReportRollbackStep` → `FinishRollback`. Reject passing both `--server` and `--policy` on startup.

- [ ] **Step 4: Verify**

  Run: `make generate && make format && make lint && make build`
  Expected: Exit 0; `0 issues.`.

---

### Task 8: Event Bus (`pkg/events` NATS JetStream + Memory Fallback) & Redis Rate Limiter (`pkg/ratelimit`)

**Files:**
- Create: `pkg/events/events.go`, `pkg/events/nats.go`, `pkg/events/memory.go`
- Create: `pkg/ratelimit/ratelimit.go`, `pkg/ratelimit/redis.go`, `pkg/ratelimit/memory.go`, `pkg/middleware/ratelimit.go`
- Modify: `compose.yaml` (add `platform` profile with `nats:2.11-alpine`, `redis:8-alpine`, `axllent/mailpit`)

**Interfaces:**
- Produces:
  - `events.Bus` (`Publish(ctx, subject, msg)`, `Subscribe(ctx, stream, consumer, subject, handler)`, `Close()`)
  - `events.NewNATSBus(ctx, natsURL)` (provisions `AGENT_EVENTS`, `JOBS_EMAIL`, `JOBS_WEBHOOK`, `JOBS_METERING`, `DLQ`) & `events.NewMemoryBus(bufferSize)`
  - Typed envelopes including `ActionRecordedEvent`, `RollbackEvent`, `PolicyUpdatedEvent`, `QuotaWarningEvent`, `ApprovalRequestedEvent`, `ApprovalDecidedEvent`, `EmailJob`, `WebhookJob`, `MeteringEvent`
  - `ratelimit.Limiter` (`Allow(ctx, key, limit, window) (bool, time.Duration, error)`) + Redis & Memory implementations + `middleware.RateLimitInterceptor`

- [ ] **Step 1: Implement `pkg/events` (NATS JetStream + Memory fallback)**

  Define typed JSON event envelopes with `event_id`, `org_id`, `occurred_at`, and trace headers. Provision JetStream streams with max-deliveries → `DLQ` routing in `nats.go` and bounded fan-out dispatch in `memory.go`.

- [ ] **Step 2: Implement `pkg/ratelimit` and `pkg/middleware/ratelimit.go`**

  Implement sliding-window rate limiting on `github.com/redis/go-redis/v9` (plus short-TTL cache helpers for API keys/memberships invalidated via NATS) and in-memory fallback when `REDIS_URL` is empty. Map exceeded limits to `connect.CodeResourceExhausted`.

- [ ] **Step 3: Add `platform` profile services to `compose.yaml`**

  Add `nats` (`nats:2.11-alpine`, `-js`, `4222`/`8222`), `redis` (`redis:8-alpine`, `6379`), and `mailpit` (`axllent/mailpit:latest`, `1025`/`8025`) under `profiles: ["platform"]`.

- [ ] **Step 4: Verify**

  Run: `go mod tidy && make format && make lint && make build`
  Expected: Exit 0; `0 issues.`.

---

### Task 9: Notification, Email, & Multi-Tenant Slack OAuth v2 (`pkg/db/notification`, `pkg/email`, `pkg/notify`)

**Files:**
- Create: `pkg/db/notification/migrations/20261231000001_create_notifications.sql`, `pkg/db/notification/queries/notifications.sql`, `pkg/db/notification/sqlc.yaml`, `pkg/db/notification/db.go`
- Generate: `pkg/db/notification/sqlc/*`, `gen/notification/v1/*`
- Create: `proto/notification/v1/notification.proto`, `pkg/email/email.go`, `pkg/email/smtp.go`, `pkg/email/resend.go`, `pkg/email/templates.go`, `pkg/notify/notify.go`, `pkg/notify/webhook.go`, `pkg/notify/chat.go`, `pkg/service/notification.go`, `pkg/handler/notification.go`, `pkg/handler/slack_oauth.go`

**Interfaces:**
- Consumes: `pkg/netutil`, `pkg/events`, `pkg/service` (`KeystoreService`), `pkg/apperr`
- Produces:
  - `notificationdb.DB` (`Migrations`, `InTx`, embedded `*notificationsqlc.Queries`)
  - `email.Sender` (`Send(ctx, Message) error`) with SMTP (Mailpit/generic) and Resend HTTP providers + embedded HTML/text templates
  - `notify.Dispatcher` (`SendSlack`, `SendSlackApprovalCard`, `UpdateSlackResponseURL`, `SendDiscord`, `SendPagerDuty`, `SendSignedWebhook` with `X-AgentUndo-Signature: v1=<hmac-sha256>`)
  - `service.NotificationService` (`CreateChannel`, `ListChannels`, `DeleteChannel`, `CreateAlertRule`, `ListAlertRules`, `DeleteAlertRule`, `ListDeliveries`, `SendTestNotification`, `EvaluateEvent`, `BeginSlackInstall`, `CompleteSlackInstall`, `GetSlackInstallation`, `GetSlackInstallationByTeam`, `LinkSlackUser`, `LookupLinkedUser`)
  - HTTP handlers `GET /oauth/slack/install` and `GET /oauth/slack/callback`

- [ ] **Step 1: Create `notification_db` schema, queries, proto, and regenerate**

  Create `notification_channels` (storing `secret_ref` pointing to `keystore_db` + `config_json JSONB`), `slack_installations` (`org_id PK`, `team_id UNIQUE`, `team_name`, `bot_user_id`, `bot_token_secret_ref`, `default_approval_channel_id`), `slack_user_links` (`(org_id, slack_user_id) PK`, `user_id`), `alert_rules`, and `notification_deliveries`. Define `proto/notification/v1/notification.proto` and run `make generate`.

- [ ] **Step 2: Implement `pkg/email` and `pkg/notify`**

  Implement SMTP sender (`axllent/mailpit` ready) and Resend HTTP sender using `pkg/retry` (429/5xx only). Implement Slack Block Kit sender (`chat.postMessage` + `response_url` updater), Discord, PagerDuty, and HMAC-SHA256 signed webhook dispatchers over `netutil.NewSSRFProtectedHTTPClient`.

- [ ] **Step 3: Implement `NotificationService`, `NotificationHandler`, and Slack OAuth v2 endpoints**

  Store channel secrets and Slack OAuth `xoxb-...` bot tokens exclusively via `KeystoreService`, never returning raw secrets. Implement signed-state `GET /oauth/slack/install` and `GET /oauth/slack/callback` exchanging OAuth codes using `SLACK_CLIENT_ID`/`SLACK_CLIENT_SECRET`, plus single-tenant env-var fallback (`SLACK_BOT_TOKEN` + `SLACK_APPROVAL_CHANNEL`).

- [ ] **Step 4: Verify**

  Run: `make generate && make format && make lint && make build`
  Expected: Exit 0; `0 issues.`.

---

### Task 10: Human-in-the-Loop Approvals & Slack Interactive Gate (`proto/approval/v1`, `pkg/db/approval`)

**Files:**
- Create: `pkg/db/approval/migrations/20261231000001_create_approvals.sql`, `pkg/db/approval/queries/approvals.sql`, `pkg/db/approval/sqlc.yaml`, `pkg/db/approval/db.go`
- Generate: `pkg/db/approval/sqlc/*`, `gen/approval/v1/*`
- Create: `proto/approval/v1/approval.proto`, `pkg/service/approval.go`, `pkg/handler/approval.go`, `pkg/handler/slack_interactions.go`
- Modify: `pkg/service/intercept.go`, `pkg/mcp/remote.go`

**Interfaces:**
- Consumes: `pkg/events`, `pkg/notify`, `pkg/service` (`NotificationService`, `AuthService`), `pkg/billing` (`AllowApprovals`, `AllowMultiApprover`)
- Produces:
  - `approvaldb.DB` (`Migrations`, `InTx`, embedded `*approvalsqlc.Queries`)
  - `service.ApprovalService` (`RequestApproval`, `WatchApproval`, `ListPendingApprovals`, `RecordVote`, `MarkSlackMessage`, `ExpireTimedOut`)
  - `approval.v1.ApprovalService` Connect-Go RPCs (`RequestAndWatchApproval` server-streaming, `ListPendingApprovals`, `DecideApproval`)
  - `handler.SlackInteractions` (`POST /webhooks/slack/interactions` — HMAC-SHA256 + 5-min replay check + `team_id` tenant validation + optional `slack_user_links` RBAC check + `response_url` card update)

- [ ] **Step 1: Create `approval_db` schema, queries, proto, and regenerate**

  Create `approval_requests` (`id`, `org_id`, `run_id`, `client_request_id`, `tool_name`, `adapter_name`, `arguments_json`, `risk_summary_json`, `required_approvals`, `approval_channel_id`, `approver_roles TEXT[]`, `slack_channel_id`, `slack_message_ts`, `status` — `PENDING`/`APPROVED`/`DENIED`/`EXPIRED`, `expires_at`, `created_at`, `resolved_at`, `UNIQUE (run_id, client_request_id)`) and `approval_votes` (`id`, `request_id`, `reviewer_id`, `reviewer_source` — `DASHBOARD`/`SLACK`, `decision` — `APPROVE`/`DENY`, `note`, `created_at`, `UNIQUE (request_id, reviewer_id)`). Define `proto/approval/v1/approval.proto` and run `make generate`.

- [ ] **Step 2: Implement `ApprovalService` and streaming `ApprovalHandler`**

  Implement idempotent `RequestAndWatchApproval` (flushing initial `PENDING` frame immediately, clearing HTTP `WriteTimeout` via `http.NewResponseController`, subscribing to `agent.events.approval.decided` + checking DB to prevent missed-event races up to `APPROVAL_TIMEOUT` default 5m). In `RecordVote`, execute inside `approval_db.InTx`: any `DENY` resolves immediately to `DENIED`; `APPROVE` resolves to `APPROVED` once distinct approve votes `>= required_approvals`, then publish `agent.events.approval.decided`.

- [ ] **Step 3: Implement `POST /webhooks/slack/interactions` and wire into `InterceptCall` / `mcp.RemoteInterceptor`**

  Verify `X-Slack-Signature` + `X-Slack-Request-Timestamp` (5m window) using `SLACK_SIGNING_SECRET`, verify `payload.team.id` against `slack_installations.team_id` for `request.OrgID`, enforce `approver_roles` via `slack_user_links` + `AuthService.GetMembershipRole` when configured, call `RecordVote`, and post updated Block Kit status to `response_url`. In `InterceptCall` and `mcp.RemoteInterceptor`: execute approved calls directly with best-effort post-approval snapshot (recording `approved_by` and `approval_ref`), and fail closed (`BLOCKED`) on timeout, denial, or headless local SQLite mode.

- [ ] **Step 4: Verify**

  Run: `make generate && make format && make lint && make build`
  Expected: Exit 0; `0 issues.`.

---

### Task 11: Pluggable Stripe Billing Service (`pkg/db/billing`, `pkg/billing`)

**Files:**
- Create: `pkg/db/billing/migrations/20261231000001_create_billing.sql`, `pkg/db/billing/queries/billing.sql`, `pkg/db/billing/sqlc.yaml`, `pkg/db/billing/db.go`
- Generate: `pkg/db/billing/sqlc/*`, `gen/billing/v1/*`
- Create: `proto/billing/v1/billing.proto`, `pkg/billing/enforcer.go`, `pkg/billing/stripe.go`, `pkg/service/billing.go`, `pkg/handler/billing.go`
- Modify: `pkg/service/policy.go`, `pkg/handler/ingest.go`

**Interfaces:**
- Consumes: `pkg/retry`, `pkg/events`, `pkg/apperr`
- Produces:
  - `billingdb.DB` (`Migrations`, `InTx`, embedded `*billingsqlc.Queries`)
  - `billing.QuotaEnforcer` (`CheckStartRun`, `CheckAddMember`, `RetentionDays`, `AllowApprovals`, `AllowMultiApprover`, `AllowEnvironments`, `AllowBulkRollback`, `AllowConnector(ctx, orgID, adapterName)`) + `billing.NoopQuotaEnforcer` (used when `BILLING_ENABLED=false`)
  - `service.BillingService` (`GetSubscription`, `ListPlans`, `GetUsage`, `CreateCheckoutSession`, `CreateBillingPortalSession`, `HandleStripeWebhook`, `RecordUsage`, `FlushUnsyncedUsage`)
  - `handler.BillingHandler` + `handler.StripeWebhook` (`POST /webhooks/stripe`)

- [ ] **Step 1: Create `billing_db` schema, seeded Free/Pro/Team plans, queries, proto, and regenerate**

  Create `plans` seeded with `free` (1,000 actions/mo, 3d retention, 1 seat, core adapters), `pro` (\$79/mo, 25,000 actions/mo, 30d, 5 seats, native connectors + Slack 1-click approvals), `team` (\$249/mo, 150,000 actions/mo, 90d, 20 seats, + webhook adapters + multi-approver + environments + bulk rollback), and `enterprise`. Create `subscriptions`, `usage_buckets`, and `stripe_events` (`event_id PK`). Define `proto/billing/v1/billing.proto` and run `make generate`.

- [ ] **Step 2: Implement `pkg/billing/enforcer.go`, `pkg/billing/stripe.go`, `BillingService`, and `BillingHandler`**

  Implement lightweight Stripe REST API client (`net/http` + `pkg/retry`, HMAC `Stripe-Signature` verification) and `StripeQuotaEnforcer` (gating `StartRun`, emitting `QUOTA_WARNING` at 80%/100%, never blocking `RecordAction` or rollbacks). Process Stripe webhooks idempotently inside `billingdb.InTx`.

- [ ] **Step 3: Wire `AllowConnector` / `AllowEnvironments` / `AllowBulkRollback` checks**

  Enforce `AllowConnector` and `AllowEnvironments` in `PolicyService.UpdatePolicy` and `IngestService.GetEffectivePolicy` (stripping downgraded connectors on read when `BILLING_ENABLED=true`), and `AllowBulkRollback` in `JournalService.BulkRollbackRuns`.

- [ ] **Step 4: Verify**

  Run: `make generate && make format && make lint && make build`
  Expected: Exit 0; `0 issues.`.

---

### Task 12: Dedicated Background Worker Binary (`cmd/worker`) & Retention Pruning

**Files:**
- Create: `pkg/workerjobs/consumers.go`, `pkg/workerjobs/cron.go`, `cmd/worker/main.go`

**Interfaces:**
- Consumes: `pkg/events`, `pkg/email`, `pkg/notify`, `pkg/service` (`NotificationService`, `ApprovalService`, `BillingService`, `KeystoreService`), `pkg/db/journal`, `pkg/db/auth`
- Produces:
  - `bin/worker` binary consuming `AGENT_EVENTS` (including `agent.events.approval.requested` → Slack Block Kit dispatch), `JOBS_EMAIL`, `JOBS_WEBHOOK`, `JOBS_METERING`, and running advisory-locked schedules (hourly Retention Pruner, 15m Stripe Usage Reporter, 1m Approval Expiration Sweeper, daily Session Cleaner)

- [ ] **Step 1: Implement JetStream consumers (`pkg/workerjobs/consumers.go`) and cron scheduler (`pkg/workerjobs/cron.go`)**

  Consume `AGENT_EVENTS` (fan out to `NotificationService.EvaluateEvent`, `JOBS_METERING`, and Slack Block Kit delivery for `ApprovalRequestedEvent` recording `slack_channel_id` + `slack_message_ts` via `ApprovalService.MarkSlackMessage`), `JOBS_EMAIL`, `JOBS_WEBHOOK`, and `JOBS_METERING`. Run advisory-locked schedules for hourly `PruneExpiredActionSnapshots`, 1m `ApprovalService.ExpireTimedOut`, 15m `BillingService.FlushUnsyncedUsage` (when `BILLING_ENABLED=true`), and daily `auth_db` session/invitation cleanup.

- [ ] **Step 2: Implement `cmd/worker/main.go`**

  Graceful shutdown on `SIGINT`/`SIGTERM`, connects configured DBs + `KeystoreService` + NATS JetStream + health probe endpoint, drains in-flight messages cleanly.

- [ ] **Step 3: Verify**

  Run: `make format && make lint && make build`
  Expected: Exit 0; `0 issues.`.

---

### Task 13: OpenTelemetry Tracing & Prometheus Metrics (`pkg/telemetry`)

**Files:**
- Create: `pkg/telemetry/telemetry.go`
- Modify: `compose.yaml` (add `observability` profile with `jaegertracing/jaeger:2.22.0`, `prom/prometheus:latest`, `grafana/grafana:latest`)

**Interfaces:**
- Produces:
  - `telemetry.Setup(ctx, Config) (*Provider, error)` (`Shutdown(ctx)`, `ConnectInterceptor()`, `MetricsHandler() http.Handler`, `RecordAction(...)`, `RecordRollback(...)`, `RecordApproval(...)`)

- [ ] **Step 1: Implement `pkg/telemetry/telemetry.go`**

  Configure OTel TracerProvider exporting to `OTEL_EXPORTER_OTLP_ENDPOINT` (no-op when unset), Connect-Go `otelconnect` interceptor, and Prometheus metrics registry (`agent_undo_actions_total`, `agent_undo_intercept_duration_seconds`, `agent_undo_rollbacks_total`, `agent_undo_approvals_total`, `agent_undo_active_streams`).

- [ ] **Step 2: Add `observability` profile to `compose.yaml`**

  Wire `jaeger` (`4317`/`16686`), `prometheus` (`9090`), and `grafana` (`3001`) under `profiles: ["observability"]`.

- [ ] **Step 3: Verify**

  Run: `go mod tidy && make format && make lint && make build`
  Expected: Exit 0; `0 issues.`.

---

### Task 12: Split 1-Binary-Per-DB Services & Zero-Trust Internal Auth

**Files:**
- Create: `pkg/middleware/internal_auth.go`
- Modify: `proto/auth/v1/auth.proto` (add `AuthenticateBearer`, `CountOrgMembers` internal RPCs), `proto/policy/v1/policy.proto` (add `ResolveConnectorSecret` internal RPC), `proto/billing/v1/billing.proto` (add `CheckStartRun` / `CheckAddMember` / `GetRetentionDays` internal quota RPCs); Regenerate: `gen/auth/v1/*`, `gen/policy/v1/*`, `gen/billing/v1/*`
- Modify: `pkg/handler/auth.go`, `pkg/handler/billing.go`, `pkg/handler/policy.go`, `pkg/service/journal.go`, `pkg/service/policy.go`, `pkg/service/auth.go` (wire `events.Bus` publishing + Redis invalidation hooks + internal Connect-Go clients for cross-service `PolicyService` and optional `BillingService` calls)
- Create: `cmd/auth/main.go`, `cmd/policy/main.go`, `cmd/journal/main.go`, `cmd/notification/main.go`, `cmd/billing/main.go`
- Modify: `pkg/bootstrap/bootstrap.go`, `Dockerfile`, `Makefile`

**Interfaces:**
- Consumes: Tasks 4–11 (`AuthService`, `PolicyService`, `JournalService`, `IngestHandler`, `NotificationService`, `BillingService`, `events.Bus`, `ratelimit.Cache`, `telemetry.Provider`)
- Produces:
  - `middleware.SignInternalPrincipal(secret, serviceName, procedure string, p Principal, now time.Time) (http.Header, error)` & `middleware.InternalAuthInterceptor(secret string, mode AuthMode, defaultTenantID string, opts ...)` (fail-closed HMAC-SHA256 + ±30s timestamp replay check + per-procedure caller allowlists)
  - 5 dedicated domain service binaries (`bin/auth`, `bin/policy`, `bin/journal`, `bin/notification`, `bin/billing`), each connecting ONLY to its own PostgreSQL DB (`auth_db`, `policy_db`, `journal_db`, `notification_db`, `billing_db`), running `AUTO_MIGRATE` for its own DB, exposing `/livez`, `/readyz`, `/metrics`, and rejecting unsigned direct requests
  - Remote Connect-Go adapters in `cmd/journal` calling `cmd/policy` (`GetPolicy`, `ResolveConnectorSecret`) and optional `cmd/billing` (`CheckStartRun`) over signed internal RPCs
  - Multi-stage `Dockerfile` building all service binaries cleanly (`gateway`, `auth`, `policy`, `journal`, `notification`, `billing`, `worker`) and `Makefile` targets (`build-gateway`, `build-auth`, `build-policy`, `build-journal`, `build-notification`, `build-billing`, `build-worker`, `migrate-auth`, `migrate-notification`, `migrate-billing`)

- [x] **Step 1: Implement `pkg/middleware/internal_auth.go` and additive internal RPCs in `proto/auth/v1`, `proto/policy/v1`, & `proto/billing/v1`**

  Implement HMAC-SHA256 signed internal principal headers (`X-Internal-Principal`, `X-Internal-Timestamp`, `X-Internal-Signature`, `X-Internal-Service`) with ±30s skew guard, `hmac.Equal`, and least-privilege per-procedure caller allowlists. Run `make generate`.

- [x] **Step 2: Consolidate Wave 2 config in `pkg/bootstrap/bootstrap.go` and add event publishing hooks**

  Expand `bootstrap.Config` with all Wave 2 env vars, add optional `With*EventBus` publishing hooks to `JournalService`, `PolicyService`, and `AuthService`, and consolidate `cmd/worker/main.go` to reuse `bootstrap.Config`.

- [x] **Step 3: Create the 5 focused 1-binary-per-DB entrypoints (`cmd/auth`, `cmd/policy`, `cmd/journal`, `cmd/notification`, `cmd/billing`), update `Dockerfile` & `Makefile`**

  Each binary owns exactly one DB pool, runs `AUTO_MIGRATE` for that DB only, mounts its Connect-Go handler with `telemetry` + `InternalAuthInterceptor`, publishes its domain events to `events.Bus`, and serves `/livez`, `/readyz`, and `/metrics` with graceful shutdown.

- [x] **Step 4: Verify**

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
  - Browser/Frontend security layer: strict `CORS_ALLOWED_ORIGINS` allowlist, security headers, stripping of all inbound `X-Internal-*` headers, `TRUSTED_PROXIES`-aware client IP extraction, per-IP brute-force + auth-miss + per-principal sliding-window rate limits, request body size caps on non-streaming routes, streaming-safe reverse proxy (`FlushInterval: -1`, cleared `WriteTimeout` for `WatchRun`), and internal-only `/metrics` listener (`GATEWAY_METRICS_ADDR`)
  - Dual refresh-token transport: HttpOnly `au_refresh` cookie + strict `Origin` CSRF validation for browsers alongside JSON refresh tokens for CLI/native clients.

- [x] **Step 1: Implement gateway security headers, strict CORS, trusted-proxy IP extraction, and brute-force + org rate limiting (`pkg/gateway/security.go`)**
- [x] **Step 2: Implement Redis-cached remote authentication, RBAC enforcement, and HMAC principal signing (`pkg/gateway/auth.go`)**
- [x] **Step 3: Implement HttpOnly refresh-cookie bridge (`pkg/gateway/cookies.go`), streaming-safe reverse proxy (`pkg/gateway/proxy.go`), and `cmd/gateway/main.go`**
- [x] **Step 4: Verify**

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

## Wave 3: Scale Storage & Enterprise Compliance (Stage 4 — After Stage 3 Connectors)

### Wave 3 Polish & Cleanup Backlog (Deferred from Wave 2)

- **Auth/Crypto:** stricter PHC Argon2id parsing, `verifyJWT` `.Strict()` base64 / `Iat <= 0`, `users.email` lowercase `CHECK`, unverified OAuth verification token, `authenticateAPIKey` defer `cancel()`, optional `secretbox` GCM AAD helpers, `cloneRPCPolicy` role-case normalization, `ListConnectorSecretNames` empty slice vs `nil`.
- **Events/Notify/Billing/CLI:** `MemoryBus` struct map key & cloning `msg` across retries, `middleware/ratelimit.go` short-circuiting canceled contexts before `failOpen`, rune-boundary error truncation, `enforcer.go` float64 clamp before `int(...)` & selective `markWarned` pruning, `notification_deliveries` composite tenant FKs, `consumers.go` keeping `outMsg.ID = env.EventID`, `PollDeviceAuth` honoring `Retry-After`, preserving `listErr` in `verifyRemoteAPIKey`, aligning `whoami` `includePolicyDB`, strict reverse `seq_num` check on remote step reports.
- **Infra/Observability:** Prometheus scrape config targeting internal `:9091` endpoints, container healthchecks on `mailpit`/`jaeger`/`prometheus`/`grafana`, keeping `keystore_db` / `approval_db` in `scripts/init-dbs.sql` aligned with Wave 3 services.

### Task 15: Human-in-the-Loop Approvals (`proto/approval/v1`, `pkg/db/approval`) & Keystore (`pkg/db/keystore`)

**Files:**
- Create: `pkg/db/approval/` (`migrations/`, `queries/`, `sqlc.yaml`, `db.go`, `sqlc/*`), `pkg/db/keystore/` (`migrations/`, `queries/`, `sqlc.yaml`, `db.go`, `sqlc/*`)
- Create: `proto/approval/v1/approval.proto`, `proto/keystore/v1/keystore.proto`; Generate: `gen/approval/v1/*`, `gen/keystore/v1/*`
- Create: `pkg/service/approval.go`, `pkg/handler/approval.go`, `cmd/approval/main.go`, `cmd/keystore/main.go`
- Modify: `pkg/policy/policy.go`, `pkg/service/intercept.go`, `pkg/mcp/remote.go`, `pkg/workerjobs/consumers.go`, `cmd/gateway/main.go`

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

### Task 16: S3 / Cloudflare R2 Large Snapshot & Inverse-Plan Offload (`pkg/storage`)

**Files:**
- Create: `pkg/storage/storage.go`, `pkg/storage/s3.go`
- Modify: `proto/journal/v1/journal.proto`; Regenerate: `gen/journal/v1/*`
- Modify: `pkg/service/intercept.go`, `pkg/service/journal.go`, `pkg/service/rollback.go`, `pkg/handler/journal.go`, `pkg/workerjobs/cron.go`, `pkg/bootstrap/bootstrap.go`, `.env.example`

**Interfaces:**
- Produces:
  - `storage.BlobStore` (`Put(ctx, key, data)`, `Get(ctx, key)`, `Delete(ctx, key)`) + S3/R2/MinIO implementation (no-op inline JSONB when `S3_BUCKET` is unset)
  - Additive `journal.v1.Action` flags (`before_state_offloaded`, `after_state_offloaded`) + `RunService.GetActionSnapshot(action_id, field)` RPC

- [ ] **Step 1: Implement `pkg/storage` S3-compatible compressed blob store**

  Compress `before_state_json`, `after_state_json`, and `inverse_plan_json` payloads exceeding `SNAPSHOT_OFFLOAD_THRESHOLD_BYTES` (default `65536`) with zstd/gzip, upload to `s3://<bucket>/<org_id>/<run_id>/<action_id>/<field>.zst`, and store compact JSON pointer `{"$blob_ref":"...","encoding":"gzip","bytes":...}` in `journal_db`.

- [ ] **Step 2: Add `GetActionSnapshot` RPC, bounded `ListActions`, rollback hydration, and retention GC**

  Keep `ListActions` bounded by setting `before_state_offloaded` / `after_state_offloaded` instead of streaming huge S3 blobs inline; serve full snapshots on demand via `RunService.GetActionSnapshot`; hydrate offloaded `inverse_plan_json` transparently in `RollbackRun`/`RollbackToSeq`/`BeginRollback`; delete offloaded S3 objects inside `cmd/worker`'s hourly Retention Pruner before clearing `journal_db` columns.

- [ ] **Step 3: Verify**

  Run: `make generate && go mod tidy && make format && make lint && make build`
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
  - Async CSV/NDJSON audit bundle generation in `cmd/worker` with expiring signed download URLs + optional SIEM webhook sink

- [ ] **Step 1: Add additive export RPCs to `proto/journal/v1/journal.proto` and regenerate**

  Add `CreateAuditExport` (date range, environment filter, format `CSV`/`JSON`) and `GetAuditExport` (status + expiring download URL) to `RunService`. Run `make generate`.

- [ ] **Step 2: Implement `pkg/export/export.go` and worker consumer**

  Stream tenant runs and actions into CSV or NDJSON archives via `cmd/worker`, upload to `storage.BlobStore` with expiring presigned URLs, and forward `AGENT_EVENTS` to configured SIEM webhook channels.

- [ ] **Step 3: Final Verification**

  Run: `make generate && make format && make lint && make build`
  Expected: Exit 0; `0 issues.`; `bin/monitoring`, `bin/agent-undo`, and `bin/worker` all compile cleanly.
