# Project Specification: Deterministic AI Agent Action Rollback & Undo Layer (MCP Proxy)

## 1. Objective
Build an open-source, local-first **Model Context Protocol (MCP) Proxy** in **TypeScript (Node.js)** that sits between an AI agent client (e.g., Claude Desktop, Cursor, Claude Code) and downstream MCP servers.

The proxy intercepts every `tools/call` request, snapshots the target system's state *before* write operations execute, records an immutable action journal in SQLite, and provides **1-click reverse-chronological bulk rollback** via CLI and a local web UI.

---

## 2. Tech Stack (Strict)
- **Runtime & Language:** TypeScript (strict mode), Node.js 20+ (ESM).
- **MCP Protocol:** `@modelcontextprotocol/sdk` (TypeScript SDK).
- **Database:** Local SQLite using `better-sqlite3` and `drizzle-orm` (or clean parameterized SQL).
- **CLI:** `commander` (entry point executable via `npx`).
- **Local Web UI:** React + Vite + Tailwind CSS served locally on `http://localhost:4040` via a lightweight Node HTTP/Express/Hono server.
- **Testing:** `vitest` for unit and integration tests.

---

## 3. Core Architecture: The Deterministic Intercept Loop

For every incoming JSON-RPC `tools/call` from the AI client, execute this exact 4-step pipeline:

1. **Intercept & Classify**
   Classify the tool call using a configurable policy ruleset (`policy.json` / default rules):
   - `READ_ONLY` (e.g., `SELECT`, `get_*`, `list_*`): Forward immediately to the downstream MCP server; log metadata only.
   - `REVERSIBLE` (e.g., `INSERT`, `UPDATE`, `DELETE`, `create_*`, `update_*`): Proceed to Step 2.
   - `IRREVERSIBLE` (e.g., `send_email`, `drop_table`, `charge_card`, `delete_permanently`): **Hard block** by default. Return a structured MCP error to the agent explaining the action was blocked by policy (unless explicitly overridden).

2. **Pre-Execution Snapshot & Inverse Plan**
   - Before forwarding a `REVERSIBLE` call, invoke the matching **Connector Adapter** to fetch the exact `before_state` from the target system.
   - Deterministically construct an `inverse_plan` (the exact operation + payload required to restore `before_state`):
     - `INSERT` / `POST` → Inverse is `DELETE` using the newly created record's ID (captured from the tool response).
     - `UPDATE` / `PATCH` → Inverse is `UPDATE` / `PATCH` restoring the exact fields from `before_state`.
     - `DELETE` → Inverse is `INSERT` restoring the full row/object from `before_state`.
   - **Shadow Mode (`--dry-run`):** If enabled, do NOT forward write calls to the downstream server. Log the simulated diff and return a synthetic success response noting `[DRY RUN]`.

3. **Immutable Journal Write**
   - Record the action (`run_id`, `seq_num`, `tool_name`, `classification`, `args_json`, `before_state_json`, `after_state_json`, `inverse_plan_json`, `status`) in SQLite.

4. **Reverse-Chronological Bulk Rollback**
   - Triggered via CLI (`rollback <run_id>`) or the Web UI.
   - Fetch all `EXECUTED` reversible actions for `run_id` ordered by `seq_num DESC` (newest first).
   - Execute each `inverse_plan` sequentially via its Connector Adapter.
   - Mark each action `ROLLED_BACK` or `ROLLBACK_FAILED` (with exact error details). Never silently swallow rollback errors; halt or report partial rollback state clearly.

---

## 4. SQLite Database Schema

Implement the following tables in SQLite (stored at `~/.agent-undo/journal.db` by default, configurable via `--db`):

- **`runs`**:
  - `id` (TEXT PK, UUID)
  - `client_name` (TEXT)
  - `target_command` (TEXT)
  - `dry_run` (INTEGER, 0 or 1)
  - `status` (TEXT: `ACTIVE`, `COMPLETED`, `ROLLED_BACK`, `PARTIAL_ROLLBACK`)
  - `created_at` (TEXT, ISO-8601)
- **`actions`**:
  - `id` (TEXT PK, UUID)
  - `run_id` (TEXT FK -> `runs.id`)
  - `seq_num` (INTEGER, auto-incrementing per run)
  - `tool_name` (TEXT)
  - `classification` (TEXT: `READ_ONLY`, `REVERSIBLE`, `IRREVERSIBLE`)
  - `arguments_json` (TEXT)
  - `before_state_json` (TEXT, nullable)
  - `after_state_json` (TEXT, nullable)
  - `inverse_plan_json` (TEXT, nullable)
  - `status` (TEXT: `EXECUTED`, `BLOCKED`, `DRY_RUN`, `ROLLED_BACK`, `ROLLBACK_FAILED`, `FAILED`)
  - `error_message` (TEXT, nullable)
  - `created_at` (TEXT, ISO-8601)
  - `rolled_back_at` (TEXT, nullable)

---

## 5. MVP Connector Adapters (Build 2 Concrete + 1 Generic)

Design a clean `ConnectorAdapter` interface (`canHandle`, `captureBeforeState`, `buildInversePlan`, `executeRollback`) and implement:

1. **PostgreSQL Adapter (`postgres`)**:
   - Connects via `pg` using the target `DATABASE_URL`.
   - Parses `INSERT`, `UPDATE`, and `DELETE` queries (or structured tool args) to snapshot affected rows (`SELECT * FROM <table> WHERE ...`) before execution.
   - Generates parameterized inverse SQL queries to restore exact rows on rollback.
2. **REST / CRM Adapter (`hubspot` or generic REST mockable adapter)**:
   - Supports `create`, `update`, and `delete` operations on a standard REST resource (e.g., HubSpot Contacts/Deals) using `GET` for `before_state` snapshots and `POST`/`PATCH`/`DELETE` for rollback.
3. **Fallback / Policy Adapter (`generic`)**:
   - Handles any unknown tool by logging arguments and applying `policy.json` (`READ_ONLY` allowlist vs `IRREVERSIBLE` denylist).

---

## 6. CLI & Local Web UI Specifications

### CLI Commands
- `agent-undo proxy --target "<cmd> <args>" [--dry-run] [--port 4040]`
  - Spawns the downstream MCP server as a child process over stdio.
  - Exposes itself as an MCP stdio server to the upstream AI client.
  - **CRITICAL STDIO RULE:** `stdout` is strictly reserved for MCP JSON-RPC protocol frames. ALL debug logs, errors, and status messages MUST write exclusively to `stderr` or a log file.
- `agent-undo runs` — Lists recent agent runs with action counts and status.
- `agent-undo inspect <run_id>` — Prints the timeline and diffs of a run in the terminal.
- `agent-undo rollback <run_id>` — Executes reverse-chronological undo and prints a step-by-step verification report.
- `agent-undo ui [--port 4040]` — Launches the local web dashboard.

### Local Web Dashboard (`localhost:4040`)
- **Left Sidebar:** List of recent `runs` with timestamp, status badge, and count of write actions.
- **Main Panel:** Chronological timeline of `actions` for the selected run.
  - Clicking an action shows a clean **Side-by-Side JSON Diff** (`before_state` in red vs. `after_state` in green).
  - Blocked irreversible actions display a clear warning badge and policy reason.
- **Top Action Bar:** Single prominent **"Rollback Entire Run"** button (with confirmation modal) that calls `POST /api/runs/:id/rollback` and updates action statuses live.

---

## 7. Phased Implementation Plan

Build this project strictly phase-by-phase. After completing each phase, run tests and verify before moving to the next:

- **Phase 1 (Project Setup & Core Proxy):** Initialize monorepo/workspace (`packages/cli`, `packages/core`, `packages/ui`), configure TypeScript + Vitest, set up SQLite schema, and build the stdio MCP pass-through proxy with strict `stderr` logging.
- **Phase 2 (Policy Engine & Shadow Mode):** Implement tool classification (`READ_ONLY`, `REVERSIBLE`, `IRREVERSIBLE`), `policy.json` loader, blocking responses, and `--dry-run` mode.
- **Phase 3 (Connector Adapters & Rollback Engine):** Implement the `ConnectorAdapter` interface, PostgreSQL adapter, REST/HubSpot adapter, and the reverse-chronological `RollbackEngine` with full integration tests (using a local test DB/mock server).
- **Phase 4 (Local API & Diff Dashboard):** Build the local HTTP API (`/api/runs`, `/api/runs/:id/actions`, `/api/runs/:id/rollback`) and the React + Vite + Tailwind diff viewer UI.
- **Phase 5 (Packaging & Quickstart):** Wire the CLI `bin` entry for `npx`, add a working `claude_desktop_config.json` example, and write a clean `README.md`.

---

## 8. Engineering Guardrails
- Do not stub out core rollback logic or skip error handling.
- Ensure rollbacks are **idempotent** (running rollback twice on the same `run_id` must not corrupt state or re-execute already rolled-back actions).
- Keep all database writes atomic using SQLite transactions.
- Ask clarifying questions only if a critical requirement is ambiguous; otherwise, proceed through Phase 1 first and present the folder structure and test results.