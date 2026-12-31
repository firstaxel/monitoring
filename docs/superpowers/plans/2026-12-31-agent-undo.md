# Deterministic AI Agent Action Rollback & Undo Proxy Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a Proto-first, modular Go MCP rollback & policy system using **Buf + Connect-Go** mounted on `chi`, backed by separate PostgreSQL databases (`policy_db` and `journal_db`), a pluggable adapter registry (`filesystem`, `rest`, `postgres`, `generic`), transparent stdio MCP proxy, and CLI subcommands.

**Architecture:** Two cleanly separated service domains live in one Go repo: **Policy Service** (`proto/policy/v1`, `policy_db`) and **Journal & Rollback Service** (`proto/journal/v1`, `journal_db`). Connect-Go handlers mount directly onto `chi` with `h2c` and CORS for generated TypeScript Connect clients (including server-streaming `WatchRun`), while `pkg/mcp` runs a zero-SDK JSON-RPC 2.0 stdio proxy against the same transport-agnostic service layer.

**Tech Stack:** Go `1.27.2`, `chi/v5`, `connectrpc.com/connect`, `google.golang.org/protobuf`, `golang.org/x/net/http2/h2c`, `buf`, `pgx/v5`, `sqlc`, `goose`, `aarondl/null/v9`, `slog`/`tint`, existing `pkg/` toolkit.

**Spec:** [docs/superpowers/specs/2026-12-31-agent-undo-design.md](../specs/2026-12-31-agent-undo-design.md)

## Global Constraints

- Preserve Go `1.27.2` in `go.mod`, the `pkg/` layout, and `AGENTS.md` resource/error/logging conventions.
- Never hand-edit generated code under `pkg/db/policy/sqlc/`, `pkg/db/journal/sqlc/`, or `gen/`; always regenerate via `make generate`.
- Never add, write, run, propose, or plan tests unless explicitly requested (per `AGENTS.md`). Verify every task with `make format`, `make lint`, and `make build` (plus `make generate` / `go mod tidy` when schemas, queries, or protos change).
- All `slog` calls must use typed attributes (`slog.String`, `slog.Int`, `slog.Any`, etc.), `*Context` methods whenever a `context.Context` is in scope, `snake_case` keys, and lowercase messages except proper nouns.
- In `proxy` mode, `os.Stdout` is strictly reserved for newline-delimited MCP JSON-RPC frames; all logs and downstream `stderr` MUST write exclusively to `os.Stderr`.
- Enforce database-per-service isolation: `PolicyService` accesses only `policy_db`; `JournalService` accesses only `journal_db`.
- Keep `.env.example` and `compose.yaml` in sync with all `Config` fields.
- Workspace is not currently a git repository; skip commit steps unless git is initialized.

## Review Focus

1. **Large JSON-RPC frames (>64 KiB):** MCP `tools/call` arguments (e.g., `write_file` with large file contents) exceed `bufio.Scanner`'s default 64 KiB limit; `pkg/mcp` must use `bufio.Reader` (`ReadBytes('\n')`).
2. **Stdout pollution before config loads:** `pkg/log` currently binds to `os.Stdout` in `init()`; `proxy` mode must switch logging to `os.Stderr` immediately before loading config or emitting any log line.
3. **Path traversal and oversized binaries in `filesystem` adapter:** Validate paths against `AllowedRoots` via `filepath.Abs`/`filepath.Clean`/`filepath.Rel` and reject files exceeding `MaxSnapshotBytes` during `CaptureBeforeState` (`status = BLOCKED`).
4. **Concurrent or partial rollbacks & `WatchRun` disconnects:** Guard `RollbackRun` and `RollbackToSeq` with `TryAdvisoryLock`, query `status IN ('EXECUTED', 'ROLLBACK_FAILED') ORDER BY seq_num DESC`, and ensure `WatchRun` cleanly unsubscribes on client context cancellation without leaking channels or blocking writers.
5. **SQL statement safety in `postgres` adapter:** Reject multi-statement SQL, tables without primary keys, and `INSERT` statements missing both explicit PK values and `RETURNING <pk>` pre-execution during `CaptureBeforeState`.

---

## File Structure

- Modify: `pkg/log/log.go` — add `ConfigureWriter` for `os.Stderr` logging.
- Create: `scripts/init-dbs.sql` & Modify `compose.yaml`, `Makefile` — initialize `policy_db` and `journal_db` in Postgres; add `buf` + dual-DB migration/codegen targets.
- Create: `pkg/db/policy/` (`migrations/`, `queries/`, `sqlc.yaml`, `db.go`) and `pkg/db/journal/` (`migrations/`, `queries/`, `sqlc.yaml`, `db.go`) — database-per-service `pgxpool` + `sqlc` wrappers.
- Create: `buf.yaml`, `buf.gen.yaml`, `proto/policy/v1/policy.proto`, `proto/journal/v1/journal.proto`; Generate: `gen/policy/v1/*`, `gen/journal/v1/*`.
- Create: `pkg/policy/policy.go`, `pkg/policy/rules.go`, `policy.example.json` — fail-closed policy engine & SQL verb classifier.
- Create: `pkg/adapter/adapter.go`, `pkg/adapter/generic.go`, `pkg/adapter/filesystem.go`, `pkg/adapter/rest.go`, `pkg/adapter/postgres.go` — pluggable adapter registry & 4 MVP adapters.
- Modify: `pkg/service/service.go`; Create: `pkg/service/policy.go`, `pkg/service/intercept.go`, `pkg/service/rollback.go`, `pkg/service/journal.go` — `PolicyService`, `JournalService`, live `WatchRun` hub, and rollback engine.
- Create: `pkg/mcp/jsonrpc.go`, `pkg/mcp/proxy.go` — transparent JSON-RPC 2.0 stdio proxy.
- Create: `pkg/handler/policy.go`, `pkg/handler/journal.go`, `pkg/handler/cors.go`; Modify: `pkg/handler/health.go` — Connect-Go handlers + CORS + multi-DB readiness check.
- Modify: `cmd/monitoring/main.go`, `.env.example` — subcommands (`serve`, `proxy`, `runs`, `inspect`, `rollback`), `h2c` Connect-Go server, dual-DB wiring.

---

### Task 1: Stderr-Safe Logging (`pkg/log`) & Database-per-Service Schemas (`policy_db`, `journal_db`)

**Files:**
- Modify: `pkg/log/log.go:72-88`
- Create: `scripts/init-dbs.sql`
- Modify: `compose.yaml`, `Makefile`
- Create: `pkg/db/policy/sqlc.yaml`, `pkg/db/policy/db.go`, `pkg/db/policy/migrations/20261231000001_create_policies.sql`, `pkg/db/policy/queries/policies.sql`
- Create: `pkg/db/journal/sqlc.yaml`, `pkg/db/journal/db.go`, `pkg/db/journal/migrations/20261231000001_create_runs_and_actions.sql`, `pkg/db/journal/queries/runs.sql`, `pkg/db/journal/queries/actions.sql`
- Regenerate: `pkg/db/policy/sqlc/*`, `pkg/db/journal/sqlc/*`

**Interfaces:**
- Produces:
  - `log.ConfigureWriter(w *os.File, l slog.Level, format Format)`
  - `policydb.DB` (`New`, `Close`, `Ping`, `InTx`, embedded `*policysqlc.Queries` with `GetPolicy`, `UpsertPolicy`, `InsertPolicyVersion`, `ListPolicyVersions`)
  - `journaldb.DB` (`New`, `Close`, `Ping`, `InTx`, `TryAdvisoryLock`, embedded `*journalsqlc.Queries` with `CreateRun`, `GetRun`, `ListRunsWithCounts`, `UpdateRunStatus`, `CreateAction`, `NextActionSeqNum`, `ListActionsByRun`, `ListRollbackCandidates`, `ListRollbackCandidatesAfterSeq`, `MarkActionRolledBack`, `MarkActionRollbackFailed`, `GetDashboardStats`)

- [ ] **Step 1: Add `ConfigureWriter` to `pkg/log/log.go`**

  Add `ConfigureWriter(w *os.File, l slog.Level, format Format)` alongside `Configure`, refactoring `install(w *os.File, format Format)` so `proxy` mode redirects all `slog` output to `os.Stderr` before any log line is emitted.

- [ ] **Step 2: Configure dual Postgres databases in `scripts/init-dbs.sql`, `compose.yaml`, and `Makefile`**

  Mount `scripts/init-dbs.sql` into `/docker-entrypoint-initdb.d/` in `compose.yaml` to create `policy_db` and `journal_db` databases on Postgres startup. Add `migrate-policy` and `migrate-journal` targets (and have `migrate` run both) in `Makefile`, plus `POLICY_DATABASE_URL` and `JOURNAL_DATABASE_URL` env vars in `compose.yaml`.

- [ ] **Step 3: Create `policy_db` migration, queries, `sqlc.yaml`, and `pkg/db/policy/db.go`**

  - Migration creates `policies` (`tenant_id UUID PK`, `config_json JSONB NOT NULL`, `version INTEGER NOT NULL DEFAULT 1`, `updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`) and `policy_versions` (`id UUID PK`, `tenant_id UUID NOT NULL`, `version INTEGER NOT NULL`, `config_json JSONB NOT NULL`, `change_note TEXT`, `created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`, `UNIQUE (tenant_id, version)`).
  - Queries implement `GetPolicy`, `UpsertPolicy`, `InsertPolicyVersion`, and `ListPolicyVersions`.

- [ ] **Step 4: Create `journal_db` migration, queries, `sqlc.yaml`, and `pkg/db/journal/db.go`**

  - Migration creates `runs` (`id`, `tenant_id`, `client_name`, `target_command`, `dry_run`, `status`, `created_at`) and `actions` (`id`, `run_id`, `seq_num`, `tool_name`, `adapter_name`, `classification`, `arguments_json`, `before_state_json`, `after_state_json`, `inverse_plan_json`, `status`, `error_message`, `created_at`, `rolled_back_at`, `UNIQUE (run_id, seq_num)`), with indexes `idx_runs_tenant_created` and `idx_actions_run_seq_desc`.
  - Queries implement all `journaldb.DB` methods including `ListRollbackCandidatesAfterSeq` (for `RollbackToSeq`) and `GetDashboardStats` (aggregating active runs, blocked actions, reversible writes, and rolled-back actions per `tenant_id`).

- [ ] **Step 5: Generate `sqlc` packages, tidy modules, and verify**

  Run: `make generate && go mod tidy && make format && make lint && make build`
  Expected: Exit 0; both `sqlc` packages generated cleanly with `aarondl/null/v9`, zero lint warnings.

---

### Task 2: Buf + Connect-Go Protobuf Contracts (`proto/` & `gen/`)

**Files:**
- Create: `buf.yaml`
- Create: `buf.gen.yaml`
- Create: `proto/policy/v1/policy.proto`
- Create: `proto/journal/v1/journal.proto`
- Modify: `Makefile` (add `proto` target invoked by `generate`)
- Generate: `gen/policy/v1/*`, `gen/journal/v1/*`

**Interfaces:**
- Produces:
  - `policyv1connect.NewPolicyServiceHandler` & `policyv1connect.PolicyServiceHandler` (`GetPolicy`, `UpdatePolicy`, `TestPolicy`, `ListPolicyVersions`)
  - `journalv1connect.NewRunServiceHandler` & `journalv1connect.RunServiceHandler` (`ListRuns`, `GetRun`, `ListActions`, `WatchRun`, `RollbackRun`, `RollbackToSeq`, `GetDashboardStats`, `ListAdapters`)

- [ ] **Step 1: Create `buf.yaml`, `buf.gen.yaml`, and wire `buf generate` in `Makefile`**

  Configure `buf.yaml` (v2) with root `proto` and standard lint/breaking rules. Configure `buf.gen.yaml` using remote plugins `buf.build/protocolbuffers/go` and `buf.build/connectrpc/go` outputting into `gen` with `paths=source_relative`. Add a pinned `BUF := go run github.com/bufbuild/buf/cmd/buf@v1.50.0` target in `Makefile` and include it in `make generate`.

- [ ] **Step 2: Define `proto/policy/v1/policy.proto`**

  Define `package policy.v1;` with `PolicyService`:
  - `GetPolicy(GetPolicyRequest) returns (GetPolicyResponse)`
  - `UpdatePolicy(UpdatePolicyRequest) returns (UpdatePolicyResponse)` (carries `config_json` and optional `change_note`)
  - `TestPolicy(TestPolicyRequest) returns (TestPolicyResponse)` (carries `tool_name`, `arguments_json`, optional draft `config_json`; returns `classification`, `reason`, `matched_rule`, `matched_adapter`)
  - `ListPolicyVersions(ListPolicyVersionsRequest) returns (ListPolicyVersionsResponse)`

- [ ] **Step 3: Define `proto/journal/v1/journal.proto`**

  Define `package journal.v1;` with `RunService`:
  - `ListRuns`, `GetRun`, `ListActions`
  - `WatchRun(WatchRunRequest) returns (stream WatchRunResponse)` (streams `Action` updates and `Run` status changes)
  - `RollbackRun(RollbackRunRequest) returns (RollbackResponse)`
  - `RollbackToSeq(RollbackToSeqRequest) returns (RollbackResponse)`
  - `GetDashboardStats(GetDashboardStatsRequest) returns (GetDashboardStatsResponse)`
  - `ListAdapters(ListAdaptersRequest) returns (ListAdaptersResponse)`

- [ ] **Step 4: Generate Go/Connect stubs, tidy `go.mod`, and verify**

  Run: `make generate && go mod tidy && make format && make lint && make build`
  Expected: Exit 0; `gen/policy/v1/` and `gen/journal/v1/` generated, `connectrpc.com/connect` and `google.golang.org/protobuf` added cleanly, zero lint errors.

---

### Task 3: Fail-Closed Policy Engine (`pkg/policy`)

**Files:**
- Create: `pkg/policy/policy.go`
- Create: `pkg/policy/rules.go`
- Create: `policy.example.json`

**Interfaces:**
- Produces:
  - `policy.Classification` (`ReadOnly`, `Reversible`, `Irreversible`)
  - `policy.Config`, `policy.Rule`, `policy.FilesystemConfig`, `policy.PostgresConfig`, `policy.RESTAdapterConfig`, `policy.Decision`
  - `policy.Load(path string) (*Engine, error)`, `policy.New(cfg Config) (*Engine, error)`, `policy.NewDefault() *Engine`
  - `(*Engine).Config() Config`
  - `(*Engine).Classify(toolName string, args json.RawMessage) Decision`

- [ ] **Step 1: Implement config types, strict validation, and loader in `pkg/policy/policy.go`**

  Implement `New(cfg Config) (*Engine, error)` validating all rule patterns (`path.Match`), classifications, and REST route templates; `Load(path string)` using `DisallowUnknownFields()`; and `NewDefault()` defaulting `DefaultClassification` to `Irreversible` (fail-closed).

- [ ] **Step 2: Implement rule matching & SQL verb inspection in `pkg/policy/rules.go`**

  Evaluate in order: (1) user-configured rules, (2) SQL verb extraction when `args` contains `sql`/`query` (multi-statement SQL -> `Irreversible`), (3) built-in defaults (`get_*`/`list_*`/`read_*` -> `ReadOnly`; `send_email`/`drop_*`/`truncate_*`/`charge_*`/`exec_*` -> `Irreversible`; `create_*`/`update_*`/`patch_*`/`delete_*`/`write_file`/`edit_file`/`delete_file`/`move_file` -> `Reversible`), (4) fail-closed `DefaultClassification`.

- [ ] **Step 3: Create `policy.example.json` and verify**

  Write `policy.example.json` illustrating rules, `filesystem`, `postgres`, and `rest_adapters`.
  Run: `make format && make lint && make build`
  Expected: Exit 0.

---

### Task 4: Pluggable Adapter Registry, Generic Fallback & Filesystem Adapter (`pkg/adapter`)

**Files:**
- Create: `pkg/adapter/adapter.go`
- Create: `pkg/adapter/generic.go`
- Create: `pkg/adapter/filesystem.go`

**Interfaces:**
- Consumes: `policy.FilesystemConfig`
- Produces:
  - `adapter.ConnectorAdapter` interface (`Name`, `CanHandle`, `CaptureBeforeState`, `CaptureAfterState`, `BuildInversePlan`, `ExecuteRollback`)
  - `adapter.Info` (`Name string`, `Enabled bool`, `Description string`)
  - `adapter.Registry` (`NewRegistry`, `Match`, `ByName`, `List`)
  - `adapter.NewGeneric() *Generic`
  - `adapter.NewFilesystem(cfg policy.FilesystemConfig) *Filesystem`

- [ ] **Step 1: Implement `ConnectorAdapter` and `Registry` in `pkg/adapter/adapter.go`**

  Include `List() []Info` so `RunService.ListAdapters` can report active connectors to the dashboard.

- [ ] **Step 2: Implement `Generic` fallback adapter in `pkg/adapter/generic.go`**

  Always matches when registered last; returns `nil` for `CaptureBeforeState` and `BuildInversePlan`, raw `toolResult` for `CaptureAfterState`, and an explicit unsupported error on `ExecuteRollback`.

- [ ] **Step 3: Implement `Filesystem` adapter in `pkg/adapter/filesystem.go`**

  Handles `write_file`, `edit_file`, `create_file`, `delete_file`, `move_file` + configured aliases. Validates paths against `AllowedRoots` (`filepath.Abs`/`Clean`/`Rel`), enforces `MaxSnapshotBytes` (default 1 MiB), snapshots `{path, existed, mode, content_base64}` before & after, and executes atomic temp-file-and-rename restoration, created-file removal, or move-back on rollback.

- [ ] **Step 4: Verify**

  Run: `make format && make lint && make build`
  Expected: Exit 0.

---

### Task 5: Generic REST & Optional PostgreSQL Target Adapters (`pkg/adapter`)

**Files:**
- Create: `pkg/adapter/rest.go`
- Create: `pkg/adapter/postgres.go`

**Interfaces:**
- Consumes: `policy.RESTAdapterConfig`, `policy.PostgresConfig`, `pkg/retry`, `pgxpool`
- Produces:
  - `adapter.NewREST(routes []policy.RESTAdapterConfig, client *http.Client) *REST`
  - `adapter.NewPostgres(ctx context.Context, targetDatabaseURL string, cfg policy.PostgresConfig) (*Postgres, error)`
  - `(*Postgres).Close()`

- [ ] **Step 1: Implement `REST` adapter in `pkg/adapter/rest.go`**

  Matches configured tool routes, renders `PathTemplate` from args, resolves auth header from `AuthEnv`, retries only transient 5xx/429 errors via `pkg/retry` (`WithRetryIf` + `After`), snapshots via `GET`, extracts created ID via dot-path `ResponseIDPath`, and executes inverse `DELETE`/`PATCH`/`PUT`/`POST` on rollback.

- [ ] **Step 2: Implement `Postgres` target adapter in `pkg/adapter/postgres.go`**

  Connects to `targetDatabaseURL` via `pgxpool`, queries PKs from `pg_index`/`pg_attribute`, rejects multi-statement/unparseable/no-PK writes and `INSERT`s lacking both explicit PK values and `RETURNING <pk>` during `CaptureBeforeState`, snapshots affected rows via `SELECT *`, re-queries after execution, and runs parameterized inverse SQL inside a target-DB transaction on rollback.

- [ ] **Step 3: Verify**

  Run: `make format && make lint && make build`
  Expected: Exit 0.

---

### Task 6: Modular `PolicyService` & `JournalService` (`pkg/service`)

**Files:**
- Modify: `pkg/service/service.go`
- Create: `pkg/service/policy.go`
- Create: `pkg/service/intercept.go`
- Create: `pkg/service/rollback.go`
- Create: `pkg/service/journal.go`

**Interfaces:**
- Consumes: `pkg/db/policy` (`*policydb.DB`), `pkg/db/journal` (`*journaldb.DB`), `pkg/policy`, `pkg/adapter`, `pkg/apperr`
- Produces:
  - `service.PolicyService` (`NewPolicyService`, `GetPolicy`, `UpdatePolicy`, `TestPolicy`, `ListPolicyVersions`, `ActiveEngine`)
  - `service.JournalService` (`NewJournalService`, `StartRun`, `CompleteRun`, `InterceptCall`, `ListRuns`, `GetRun`, `ListActions`, `SubscribeRun`, `RollbackRun`, `RollbackToSeq`, `GetDashboardStats`, `ListAdapters`)

- [ ] **Step 1: Implement `PolicyService` in `pkg/service/policy.go`**

  Owns `policy_db` exclusively (`PolicyRepository` interface). Implements `GetPolicy` (falling back to startup `policy.json`/defaults), `UpdatePolicy` (validates via `policy.New(cfg)`, upserts `policies` and inserts `policy_versions` inside `InTx`), `ListPolicyVersions`, `TestPolicy` (evaluates against active or draft config + `adapters.Match`), and `ActiveEngine(ctx, tenantID)`.

- [ ] **Step 2: Implement `InterceptCall` in `pkg/service/intercept.go`**

  Depends on a minimal `PolicyProvider` interface (`ActiveEngine(ctx, tenantID) (*policy.Engine, error)`) rather than `policy_db` directly. Executes the 4-step loop (classify -> snapshot -> dry-run/forward -> after-state + inverse plan -> atomic `journal_db.InTx` write) and publishes the new action to `WatchRun` subscribers.

- [ ] **Step 3: Implement `RollbackRun` & `RollbackToSeq` in `pkg/service/rollback.go`**

  Acquires `TryAdvisoryLock` per `run_id` (`apperr.ErrConflict` if locked), fetches `EXECUTED`/`ROLLBACK_FAILED` candidates in `seq_num DESC` order (filtering `seq_num > targetSeq` for `RollbackToSeq`), skips null `inverse_plan` with `SKIPPED_NO_INVERSE`, halts on failure (`ROLLBACK_FAILED`, run `PARTIAL_ROLLBACK`), and publishes live step updates to `WatchRun` subscribers.

- [ ] **Step 4: Implement run queries, `WatchRun` pub-sub hub, stats & adapter listing in `pkg/service/journal.go`**

  Implement `ListRuns`, `GetRun`, `ListActions`, `GetDashboardStats`, `ListAdapters`, and an in-memory per-run subscriber hub (`SubscribeRun(ctx, runID) (<-chan RunEvent, func())`) that drops slow subscribers cleanly without blocking intercept/rollback and unsubscribes on `ctx.Done()`.

- [ ] **Step 5: Verify**

  Run: `make format && make lint && make build`
  Expected: Exit 0.

---

### Task 7: Transparent JSON-RPC 2.0 Stdio MCP Proxy (`pkg/mcp`)

**Files:**
- Create: `pkg/mcp/jsonrpc.go`
- Create: `pkg/mcp/proxy.go`

**Interfaces:**
- Consumes: `Interceptor` interface satisfied by `*service.JournalService` (`StartRun`, `CompleteRun`, `InterceptCall`)
- Produces:
  - `mcp.ProxyConfig`, `mcp.NewProxy(interceptor Interceptor, cfg ProxyConfig) *Proxy`, `(*Proxy).Run(ctx context.Context) error`

- [ ] **Step 1: Implement JSON-RPC 2.0 envelopes & MCP response builders in `pkg/mcp/jsonrpc.go`**

  Preserve raw `id`, `method`, `params`, `result`, `error` fields verbatim; add helpers for MCP `isError: true` blocked responses and `[DRY RUN]` synthetic responses.

- [ ] **Step 2: Implement stdio proxy loop in `pkg/mcp/proxy.go`**

  Spawn downstream command via `exec.CommandContext` with downstream `stderr` -> `cfg.Stderr`. Read newline-delimited frames via `bufio.Reader` (`ReadBytes('\n')`) so payloads >64 KiB never fail. Capture `clientInfo.name` from `initialize`, pass non-`tools/call` frames untouched, correlate `tools/call` responses by JSON-RPC `id`, synchronize `stdout`/`stdin` writes with mutexes, and call `CompleteRun` on clean exit.

- [ ] **Step 3: Verify**

  Run: `make format && make lint && make build`
  Expected: Exit 0.

---

### Task 8: Connect-Go RPC Handlers (`pkg/handler`) & CLI Wiring (`cmd/monitoring`)

**Files:**
- Create: `pkg/handler/policy.go`
- Create: `pkg/handler/journal.go`
- Create: `pkg/handler/cors.go`
- Modify: `pkg/handler/health.go`
- Remove unused example handler from `pkg/handler/handler.go` (or keep shared error-mapping helpers `toConnectError`)
- Modify: `cmd/monitoring/main.go`, `.env.example`

**Interfaces:**
- Consumes: `gen/policy/v1/policyv1connect`, `gen/journal/v1/journalv1connect`, `*service.PolicyService`, `*service.JournalService`, `*mcp.Proxy`, `pkg/log`
- Produces:
  - Connect-Go handlers mounted on `chi` via `policyv1connect.NewPolicyServiceHandler` and `journalv1connect.NewRunServiceHandler`, served with `h2c.NewHandler` + CORS middleware for browser TypeScript Connect clients.
  - CLI subcommands: `serve` (default), `proxy`, `runs`, `inspect`, `rollback [--to-seq N]`.

- [ ] **Step 1: Implement Connect-Go handlers & `apperr` -> `connect.Code` mapping in `pkg/handler/`**

  Map `apperr.ErrNotFound` -> `connect.CodeNotFound`, `apperr.ErrValidation` -> `connect.CodeInvalidArgument`, `apperr.ErrConflict` -> `connect.CodeAborted`, `apperr.ErrUnauthorized` -> `connect.CodeUnauthenticated`. Implement `PolicyHandler` (`GetPolicy`, `UpdatePolicy`, `TestPolicy`, `ListPolicyVersions`) and `JournalHandler` (`ListRuns`, `GetRun`, `ListActions`, `WatchRun`, `RollbackRun`, `RollbackToSeq`, `GetDashboardStats`, `ListAdapters`). Add clean Connect-compatible CORS middleware (`pkg/handler/cors.go`) allowing `Connect-Protocol-Version`, `Connect-Timeout-Ms`, `Content-Type`, and `Authorization` headers. Update `Ready` in `pkg/handler/health.go` to accept multiple `Pinger`s (`policy_db` + `journal_db`).

- [ ] **Step 2: Wire `cmd/monitoring/main.go` and `.env.example`**

  - Add `POLICY_DATABASE_URL`, `JOURNAL_DATABASE_URL`, `DEFAULT_TENANT_ID`, `CORS_ALLOWED_ORIGINS`, `TARGET_DATABASE_URL`, and `POLICY_FILE` to `Config` and `.env.example`.
  - Detect `proxy` subcommand from `os.Args[1:]` before config loading and call `log.ConfigureWriter(os.Stderr, ...)` immediately so `os.Stdout` is never touched.
  - Mount Connect-Go handlers on `chi` with `middleware.RequestID -> middleware.Logger -> middleware.Recover -> handler.CORS`, wrapped with `h2c.NewHandler` for HTTP/2 gRPC + HTTP/1.1 Connect-Web support.
  - Implement CLI subcommands (`serve`, `proxy`, `runs`, `inspect`, `rollback [--to-seq N]`).

- [ ] **Step 3: Final verification**

  Run: `make format && make lint && make build`
  Expected: Exit 0; `bin/monitoring` compiles cleanly with zero linter issues.
