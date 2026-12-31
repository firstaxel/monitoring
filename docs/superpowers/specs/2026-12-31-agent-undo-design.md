# Design: Deterministic AI Agent Action Rollback & Undo Proxy (`monitoring` / `agent-undo`)

**Date:** 2026-12-31  
**Status:** Approved (updated for Proto-first Modular Services + Buf/Connect-Go)

---

## 1. Intent & Why

AI coding and automation agents sometimes execute unrequested or destructive edits against live systems. The author is building a **universal, plug-and-play rollback layer** in Go (on top of the existing `github.com/firstaxel/monitoring` template) that drops in front of *any* system an AI agent runs against—starting for personal debugging, with the explicit goal of offering it as a **SaaS product** with a TypeScript dashboard:

- Catch and hard-block dangerous or unrecognized tool calls before they execute (fail-closed).
- Plug into whatever systems the agent touches (filesystems, databases, REST APIs, and future connectors) via a uniform adapter registry, snapshotting target state before reversible edits into an immutable audit journal.
- Inspect what an agent run actually changed, edit policy rules live from a dashboard, and deterministically roll back an entire run (or back to a specific step) in reverse chronological order.

**Proto-first Modular SaaS Foundation:** Built as modular services in one Go repo with **Buf + Connect-Go** (`connectrpc.com/connect`) mounted on `chi`, backed by separate PostgreSQL databases (`policy_db` and `journal_db`) from day one. The TypeScript dashboard consumes generated, type-safe Connect clients (supporting unary RPCs and server-streaming `WatchRun`), and splitting `policy` and `journal` into standalone deployable binaries later requires zero changes to the client contracts.

---

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
- Adapt [SPEC.md](../../../SPEC.md) to idiomatic Go on top of the existing `monitoring` repository template as a **plug-and-play, system-agnostic** rollback proxy.
- Define clean Protobuf contracts (`proto/policy/v1/policy.proto`, `proto/journal/v1/journal.proto`) compiled via **Buf + Connect-Go** and mounted on `chi` (supporting Connect, gRPC, and gRPC-Web for the TypeScript dashboard).
- Maintain strict database-per-service separation in PostgreSQL: **`policy_db`** (owned by Policy Service) and **`journal_db`** (owned by Journal & Rollback Service), each with its own `goose` migrations and `sqlc` package.
- Intercept MCP `tools/call` requests over stdio (`proxy` subcommand) without corrupting or altering non-`tools/call` MCP protocol frames.
- Classify tool calls via live DB-backed tenant policies (falling back to `policy.json` / built-in defaults), hard-blocking `IRREVERSIBLE` and unrecognized tools by default, and supporting `--dry-run` shadow mode.
- Build a **pluggable `ConnectorAdapter` registry** shipping with four MVP adapters: **Filesystem**, **Generic REST**, **PostgreSQL** (optional SQL target), and **Generic Policy Fallback**.
- Execute **idempotent, reverse-chronological rollbacks** (`RollbackRun` and `RollbackToSeq`) protected by PostgreSQL advisory locks, never silently swallowing rollback errors.
- Expose **CLI subcommands** (`serve`, `proxy`, `runs`, `inspect`, `rollback`) alongside the Connect-Go RPC server.

### Non-Goals (Deferred)
- Frontend TypeScript dashboard UI code — built separately against the generated Buf Connect TypeScript clients once the backend RPCs are live.
- Additional target adapters beyond the MVP set (MySQL, Git, Kubernetes, S3, etc.) — designed to plug cleanly into `pkg/adapter` later.
- Separate Identity/Auth/Billing service (`CreateAPIKey`, multi-user signup, Stripe) — deferred; `tenant_id` scoping is baked in today so auth middleware plugs in cleanly later.
- Automated test suites — per `AGENTS.md`, tests are not added, planned, or run unless explicitly requested.

### Anti-Goals (Failure Modes to Avoid)
- **Polluting `stdout` in `proxy` mode:** Any log line or stray print to `stdout` breaks the upstream MCP client's JSON-RPC framing.
- **Cross-database queries between `policy_db` and `journal_db`:** Services communicate via Go interfaces (and later Connect-Go RPCs), never by joining across each other's databases.
- **Silent rollback failures or non-idempotent rollbacks:** Re-running rollback on the same `run_id` must never corrupt state or re-execute already `ROLLED_BACK` actions; any failure halts and reports exact error details.
- **Dropping or mangling unknown MCP protocol frames:** Pass non-`tools/call` messages verbatim.

---

## 3. Constraints

- **Language & Toolchain:** Go `1.27.2` (`go.mod`), verified with `make generate`, `make format`, `make lint`, and `make build`.
- **Protobuf & RPC:** `buf` (`go run github.com/bufbuild/buf/cmd/buf@...`), `connectrpc.com/connect`, `google.golang.org/protobuf`, and `golang.org/x/net/http2` (`h2c` for plaintext HTTP/2 gRPC alongside HTTP/1.1 Connect/gRPC-Web).
- **Logging:** Strict `slog` typed attributes, `*Context` methods whenever a context is in scope, `snake_case` keys, lowercase messages. `pkg/log` must support `os.Stderr` via `ConfigureWriter` and `proxy` mode must force all logging to `os.Stderr` before emitting any log line.
- **Database:** PostgreSQL via `pkg/db` (`pgxpool` + `sqlc` + `goose` migrations), with separate pools/schemas for `policy_db` (`POLICY_DATABASE_URL`) and `journal_db` (`JOURNAL_DATABASE_URL`, falling back to `DATABASE_URL` when unset for convenience). Nullable columns map to `github.com/aarondl/null/v9`. Never hand-edit `pkg/db/sqlc/` or `gen/`.

---

## 4. Approaches Considered

| Approach | Summary | Trade-offs |
|---|---|---|
| **1. Proto-first Modular Services in One Repo + Transparent JSON-RPC Stdio Proxy *(Selected)*** | Zero-SDK JSON-RPC 2.0 stdio proxy (`pkg/mcp`) + modular `PolicyService` (`policy_db`) and `JournalService` (`journal_db`) exposed via **Buf + Connect-Go** mounted on `chi`. Separate DBs and strict service interfaces allow splitting into independent binaries later with zero client changes. | Typed TypeScript Connect clients + server-streaming (`WatchRun`) out of the box; simple single-repo local dev; clean database-per-service isolation; never breaks on arbitrary downstream MCP servers. |
| **2. Separate Service Binaries from Day 1** | Independent `cmd/policy-svc`, `cmd/journal-svc`, and `cmd/proxy` binaries communicating over Connect-Go RPC from the start. | True multi-process isolation immediately, but adds orchestration and startup overhead during initial development. |
| **3. Plain REST JSON on `chi` + Single DB** | Hand-written JSON endpoints and one shared PostgreSQL database. | Simpler initially, but lacks typed TS client generation, streaming RPCs, and database-per-service boundaries for the planned SaaS dashboard. |

---

## 5. System Design

### 5.1 Package Architecture & Service Boundaries

```text
proto/
  policy/v1/policy.proto     # PolicyService (GetPolicy, UpdatePolicy, TestPolicy, ListPolicyVersions)
  journal/v1/journal.proto   # RunService (ListRuns, GetRun, ListActions, WatchRun, RollbackRun, RollbackToSeq, GetDashboardStats, ListAdapters)
gen/                         # Buf-generated Go protobuf & Connect-Go stubs (do not hand-edit)
buf.yaml / buf.gen.yaml      # Buf workspace & remote codegen config
cmd/monitoring/main.go       # CLI subcommand router (serve, proxy, runs, inspect, rollback) + DI wiring
pkg/
  log/                       # Existing + ConfigureWriter for stderr-safe logging
  db/
    policy/                  # policy_db migrations, sqlc queries, generated sqlc package
    journal/                 # journal_db migrations, sqlc queries, generated sqlc package
    db.go                    # Existing pgxpool helpers (InTx, TryAdvisoryLock, error classifiers)
  mcp/                       # Transparent JSON-RPC 2.0 stdio proxy (upstream <-> downstream child process)
  policy/                    # Fail-closed policy engine, SQL verb classifier, config validation
  adapter/                   # Pluggable ConnectorAdapter Registry + filesystem, rest, postgres, generic
  service/
    policy.go                # PolicyService (owns policy_db: live rules, history, TestPolicy)
    intercept.go             # Transport-agnostic 4-step intercept pipeline
    rollback.go              # Advisory-locked idempotent RollbackRun & RollbackToSeq
    journal.go               # Run queries, WatchRun event broadcaster, GetDashboardStats, ListAdapters
  handler/
    policy.go                # Connect-Go handler implementing policyv1connect.PolicyServiceHandler
    journal.go               # Connect-Go handler implementing journalv1connect.RunServiceHandler
    health.go                # /livez, /readyz (checks both policy_db and journal_db)
```

### 5.2 Database-per-Service PostgreSQL Schemas

#### `policy_db` (owned by Policy Service)
- **`policies`**
  - `tenant_id` `UUID PRIMARY KEY`
  - `config_json` `JSONB NOT NULL` (validated `policy.Config`)
  - `version` `INTEGER NOT NULL DEFAULT 1`
  - `updated_at` `TIMESTAMPTZ NOT NULL DEFAULT NOW()`
- **`policy_versions`** *(audit trail for dashboard history & policy rollback)*
  - `id` `UUID PRIMARY KEY`
  - `tenant_id` `UUID NOT NULL`
  - `version` `INTEGER NOT NULL`
  - `config_json` `JSONB NOT NULL`
  - `change_note` `TEXT` (nullable)
  - `created_at` `TIMESTAMPTZ NOT NULL DEFAULT NOW()`
  - `UNIQUE (tenant_id, version)`

#### `journal_db` (owned by Journal & Rollback Service)
- **`runs`**
  - `id` `UUID PRIMARY KEY`
  - `tenant_id` `UUID NOT NULL` *(defaults to `DEFAULT_TENANT_ID` locally until auth middleware injects it)*
  - `client_name` `TEXT NOT NULL`
  - `target_command` `TEXT NOT NULL`
  - `dry_run` `BOOLEAN NOT NULL DEFAULT FALSE`
  - `status` `TEXT NOT NULL` — `ACTIVE`, `COMPLETED`, `ROLLED_BACK`, `PARTIAL_ROLLBACK`
  - `created_at` `TIMESTAMPTZ NOT NULL DEFAULT NOW()`
- **`actions`**
  - `id` `UUID PRIMARY KEY`
  - `run_id` `UUID NOT NULL REFERENCES runs(id) ON DELETE CASCADE`
  - `seq_num` `INTEGER NOT NULL` (`UNIQUE (run_id, seq_num)`)
  - `tool_name` `TEXT NOT NULL`
  - `adapter_name` `TEXT NOT NULL` (`filesystem`, `rest`, `postgres`, `generic`)
  - `classification` `TEXT NOT NULL` (`READ_ONLY`, `REVERSIBLE`, `IRREVERSIBLE`)
  - `arguments_json` `JSONB NOT NULL`
  - `before_state_json` `JSONB` (nullable)
  - `after_state_json` `JSONB` (nullable)
  - `inverse_plan_json` `JSONB` (nullable)
  - `status` `TEXT NOT NULL` — `EXECUTED`, `BLOCKED`, `DRY_RUN`, `ROLLED_BACK`, `ROLLBACK_FAILED`, `FAILED`
  - `error_message` `TEXT` (nullable)
  - `created_at` `TIMESTAMPTZ NOT NULL DEFAULT NOW()`
  - `rolled_back_at` `TIMESTAMPTZ` (nullable)

Indexes: `actions(run_id, seq_num DESC)`, `runs(tenant_id, created_at DESC)`, `policy_versions(tenant_id, version DESC)`.

### 5.3 Connect-Go / Protobuf API Surface (for TypeScript Dashboard)

Mounted on `chi` alongside `/livez` and `/readyz`, with `h2c` (HTTP/2 cleartext) and configurable CORS middleware so browser-based TypeScript Connect clients (`@connectrpc/connect-web`) work directly:

- **`policy.v1.PolicyService`:**
  - `GetPolicy` — returns active tenant `config_json`, `version`, and `updated_at` (falling back to defaults if uncustomized).
  - `UpdatePolicy` — validates `policy.Config`, upserts `policies`, appends a `policy_versions` audit row in a transaction, and returns the new version.
  - `TestPolicy` — dry-evaluates `(tool_name, arguments_json)` against either the active policy or an unsaved draft config and returns `{classification, reason, matched_rule, matched_adapter}`.
  - `ListPolicyVersions` — returns recent policy version history for auditing/reverting in the dashboard.
- **`journal.v1.RunService`:**
  - `ListRuns` — paginated tenant-scoped runs with action counts (`total`, `reversible`, `blocked`, `rolled_back`).
  - `GetRun` — single run metadata and counts.
  - `ListActions` — chronological actions for a run (with `before_state`, `after_state`, `inverse_plan`, `status`, `error_message`).
  - `WatchRun` *(server-streaming RPC)* — emits live action and rollback status events for a run as they occur.
  - `RollbackRun` — full idempotent reverse-chronological rollback of a run.
  - `RollbackToSeq` — partial idempotent reverse-chronological rollback of actions with `seq_num > target_seq_num`.
  - `GetDashboardStats` — tenant-scoped overview metrics (active runs, total blocked, total reversible writes, total rollbacks).
  - `ListAdapters` — returns registered adapters (`filesystem`, `rest`, `postgres`, `generic`) and their active status.

### 5.4 Deterministic 4-Step Intercept Loop

1. **Intercept & Classify (`PolicyService` + `pkg/policy`):**
   - Load active tenant policy from `policy_db` (falling back to `policy.json` / built-in defaults) so dashboard edits take effect on the very next tool call.
   - Classify: `READ_ONLY` (forward & log), `REVERSIBLE` (proceed to Step 2), `IRREVERSIBLE` (hard-block with structured MCP error).
   - **Fail-closed default (user decision):** Unknown tools not matched by rules classify as `IRREVERSIBLE` and are hard-blocked until allowlisted.
2. **Pre-Execution Snapshot, Execution & Inverse Plan (`pkg/adapter`):**
   - Match first adapter in `Registry` (`CanHandle`).
   - Run `CaptureBeforeState`. On failure, block forwarding, record `status = BLOCKED` with `error_message`, and return MCP error (`isError: true`).
   - If `--dry-run`, skip forwarding, record `status = DRY_RUN`, return synthetic `[DRY RUN]` response.
   - Otherwise forward to downstream MCP server; if downstream fails, record `status = FAILED`.
   - On success, call `CaptureAfterState` (falling back to raw result on post-fetch failure) and `BuildInversePlan`.
3. **Atomic Journal Write (`journal_db`) + Live Event Publish:**
   - Assign `NextActionSeqNum` and insert `actions` inside `InTx`, then publish the event to any active `WatchRun` subscribers.
4. **Idempotent Reverse-Chronological Rollback (`RollbackRun` / `RollbackToSeq`):**
   - Acquire `TryAdvisoryLock(run_id)` (return `connect.CodeAborted` / `apperr.ErrConflict` if already locked).
   - Query `classification = 'REVERSIBLE' AND status IN ('EXECUTED', 'ROLLBACK_FAILED')` (plus `seq_num > target_seq_num` for `RollbackToSeq`) ordered by `seq_num DESC`.
   - Skip null `inverse_plan` with `SKIPPED_NO_INVERSE` warning; halt immediately on `ExecuteRollback` failure (`ROLLBACK_FAILED`, run `PARTIAL_ROLLBACK`).

### 5.5 Pluggable Connector Adapter Registry (`pkg/adapter`)

Four built-in MVP adapters implementing `ConnectorAdapter` (`Name`, `CanHandle`, `CaptureBeforeState`, `CaptureAfterState`, `BuildInversePlan`, `ExecuteRollback`):
1. **`filesystem`** — snapshots/restores file creates, edits, deletes, and moves with path-root validation and max snapshot size guard.
2. **`rest`** — config-driven HTTP/REST adapter using `net/http` + `pkg/retry` (retrying 5xx/429 only).
3. **`postgres`** — optional SQL target adapter (active only when `TARGET_DATABASE_URL` is set); rejects multi-statement/no-PK writes and `INSERT`s lacking both explicit PK and `RETURNING <pk>`.
4. **`generic`** — always registered last; enforces fail-closed policy and logs arguments.

### 5.6 CLI Subcommands

Single binary (`cmd/monitoring/main.go`):
- `monitoring serve` *(default)* — runs `chi` + Connect-Go (`h2c`) server on `PORT`.
- `monitoring proxy --target "<cmd> <args>" [--dry-run] [--policy <path>] [--client <name>]` — stdio MCP proxy with `stderr`-only logging.
- `monitoring runs [--limit N]` — table of recent runs.
- `monitoring inspect <run_id>` — chronological timeline and state diffs.
- `monitoring rollback <run_id> [--to-seq N]` — executes rollback and prints step-by-step report.

---

## 6. Configuration

`Config` in `cmd/monitoring/main.go` (synced with `.env.example` and `compose.yaml`):
- Existing: `LOG_LEVEL`, `LOG_FORMAT`, `DATABASE_URL`, `PORT`, `READ_TIMEOUT`, `WRITE_TIMEOUT`, `SHUTDOWN_TIMEOUT`
- Added:
  - `POLICY_DATABASE_URL` — PostgreSQL URL for `policy_db` (defaults to `DATABASE_URL` if unset).
  - `JOURNAL_DATABASE_URL` — PostgreSQL URL for `journal_db` (defaults to `DATABASE_URL` if unset).
  - `DEFAULT_TENANT_ID` — Default tenant UUID for local CLI/API usage (`00000000-0000-0000-0000-000000000000`).
  - `CORS_ALLOWED_ORIGINS` — Comma-separated origins for the TypeScript dashboard (default `http://localhost:3000,http://localhost:5173`).
  - `TARGET_DATABASE_URL` — Optional target PostgreSQL URL for the `postgres` adapter.
  - `POLICY_FILE` — Optional path to seed/fallback `policy.json`.

---

## 7. What's Left to the Builder

- Exact SQL parsing details inside `pkg/adapter/postgres.go` for single-statement `INSERT`/`UPDATE`/`DELETE`.
- Exact Buf remote plugin versions in `buf.gen.yaml` (compatible with Go `1.27.2` and `connectrpc.com/connect`).
- Terminal formatting details for `runs`, `inspect`, and `rollback`.
