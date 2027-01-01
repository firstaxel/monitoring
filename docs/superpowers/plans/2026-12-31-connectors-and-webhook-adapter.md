# Native SaaS Connectors & HTTP Webhook Adapter Protocol Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Extend `pkg/adapter` and `pkg/policy` with shared risk-escalation and idempotent-rollback hooks, PostgreSQL blast-radius/approval upgrades, five native SaaS connectors (`slack`, `hubspot`, `stripe`, `linear`, `github`), and a language-agnostic 3-endpoint HTTP Webhook Custom Adapter Protocol (`pkg/adapter/webhook.go`).

**Architecture:** All connectors live in open-source public `pkg/adapter` and implement `adapter.ConnectorAdapter` (plus optional `RiskEvaluator` and `ActionIDAwareRollback`). Every external HTTP connector shares standard `net/http` + `pkg/retry` + `netutil.NewSSRFProtectedHTTPClient` + `adapter.SecretResolver` (resolving from local env vars in `cmd/agent-undo` and from `KeystoreService` / `keystore_db` on multi-tenant `cmd/monitoring`). Plan gating (`Free` / `Pro` / `Team`) is enforced strictly when `BILLING_ENABLED=true`.

**Tech Stack:** Go `1.27.2`, Go standard `net/http` (zero vendor SDK bloat; no archived `google/go-github`), `pgx/v5`, `pkg/retry`, `pkg/netutil`, `pkg/keystore`, `pkg/policy`, `pkg/service`.

**Spec:** [docs/superpowers/specs/2026-12-31-connectors-and-webhook-adapter-design.md](../specs/2026-12-31-connectors-and-webhook-adapter-design.md)  
**Prerequisite:** Stage 2 (`docs/superpowers/plans/2026-12-31-platform-services.md`, Tasks 1–14) completed so `REQUIRE_APPROVAL`, `ApprovalService`, `KeystoreService`, `netutil.NewSSRFProtectedHTTPClient`, and `QuotaEnforcer.AllowConnector` exist.

## Global Constraints

- Preserve Go `1.27.2` in `go.mod`, the `pkg/` layout, and `AGENTS.md` resource/error/logging conventions.
- Never add, write, run, propose, or plan tests unless explicitly requested (per `AGENTS.md`). Verify every task with `make format`, `make lint`, and `make build` (plus `make generate` if any proto/sqlc file changes).
- All `slog` calls must use typed attributes (`slog.String`, `slog.Int`, `slog.Any`, etc.), `*Context` methods whenever a `context.Context` is in scope, `snake_case` keys, and lowercase messages except proper nouns.
- Preserve `os.Stderr`-only logging in `cmd/agent-undo` across all connectors.
- Never introduce heavy vendor Go SDKs or `google/go-github` (archived Dec 31, 2026); use standard `net/http` + `pkg/retry` for Slack, HubSpot, Stripe, Linear, GitHub, and Webhook adapters.
- Never read `os.Getenv` inside connectors on multi-tenant `cmd/monitoring` (`AUTH_MODE=enforced` and `ALLOW_SERVER_LOCAL_ADAPTERS=false`); resolve all credentials strictly through `adapter.SecretResolver` backed by `KeystoreService`.
- Keep all new `policy.Config` fields additive so existing `policy.json` configs remain valid under `DisallowUnknownFields()`.

## Review Focus

1. **Explicit user hard-block supremacy:** Verify an explicit `IRREVERSIBLE` rule in `policy.Config.Rules` (`Decision.IsExplicitRule == true`) can NEVER be downgraded to `REQUIRE_APPROVAL` or `REVERSIBLE` by enabled connector defaults or `RiskEvaluator`.
2. **Fail-closed risk evaluation & snapshot failures:** Verify any error from `EvaluateRisk` (e.g., unparseable Stripe `amount`, Postgres row-count failure, Webhook `/snapshot` timeout/non-2xx) blocks the tool call (`status = BLOCKED`) and never forwards downstream.
3. **Stripe rollback idempotency & metadata restoration:** Verify every Stripe rollback write carries `Idempotency-Key: undo-<action_id>`, clears newly added metadata keys by sending empty values per Stripe form-encoding rules, and distinguishes draft invoice `DELETE` vs finalized invoice `/void`.
4. **HubSpot & Slack edge cases:** Verify HubSpot `update_<object>` fetches only modified properties via `?properties=...`, handles previously unset properties cleanly on `PATCH`, logs newly assigned IDs when recreating archived records, and Slack treats `"message_not_found"` on `chat.delete` as idempotent success while checking Slack's JSON `"ok"` boolean (since Slack returns HTTP 200 on logical errors).
5. **Webhook SSRF, HMAC signing, & bounded responses:** Verify `pkg/adapter/webhook.go` enforces `https://` (unless `ALLOW_PRIVATE_WEBHOOKS=true`), uses `netutil.NewSSRFProtectedHTTPClient`, signs `timestamp + "." + raw_body` with `X-AgentUndo-Signature: v1=<hex>`, sends `X-AgentUndo-Action-ID` on `/rollback`, caps responses at 10 MiB, and never retries non-502/503/504/429 `/rollback` failures.

---

## File Structure

- Create: `pkg/adapter/http_helpers.go` — shared SSRF-aware HTTP request execution with `pkg/retry` (429/5xx + `Retry-After`), 10 MiB response cap, 256-byte error snippet truncation, tool-name normalization, and MCP `content[0].text` JSON ID extraction helpers.
- Modify: `pkg/adapter/adapter.go` — add optional `RiskEvaluator` (`RiskAssessment`, `EvaluateRisk`), `ActionIDAwareRollback` (`ExecuteRollbackWithActionID`), and update `Registry.ForPolicy` precedence order (`webhook` → `rest` → `stripe`/`hubspot`/`linear`/`github`/`slack` → `filesystem` → `postgres` → custom → `generic`).
- Modify: `pkg/policy/policy.go`, `pkg/policy/rules.go` — add `Decision.IsExplicitRule`, connector config structs (`Slack`, `HubSpot`, `Stripe`, `Linear`, `GitHub`, `WebhookAdapters`), extended `PostgresConfig` (`MaxRows`, `RequireApprovalWithoutWhere`, `RequireApprovalOnDDL`, `SecretRef`), and enabled-connector default tool classification tables.
- Modify: `pkg/service/intercept.go`, `pkg/service/rollback.go`, `pkg/mcp/remote.go` — wire `RiskEvaluator` escalation into the `REQUIRE_APPROVAL` path and `ActionIDAwareRollback` into rollback execution.
- Modify: `pkg/adapter/postgres.go` — implement `RiskEvaluator` (`MaxRows`, no-`WHERE`, DDL escalation) and optional per-org cloud DSN resolution via `SecretResolver` (returning `SKIPPED_CLIENT_ONLY` on cloud rollback when unconfigured).
- Create: `pkg/adapter/slack.go` — Slack outbound guard (`EvaluateRisk` + `chat.postMessage`/`chat.update` snapshot & `chat.delete`/`chat.update` undo).
- Create: `pkg/adapter/hubspot.go` — HubSpot CRM v3 adapter (`contacts`/`deals`/`companies`).
- Create: `pkg/adapter/stripe.go` — Stripe v1 adapter (dollar-threshold gates, customer/invoice/subscription snapshots & compensating undo, `ActionIDAwareRollback`).
- Create: `pkg/adapter/linear.go` — Linear GraphQL adapter (`create_issue`, `update_issue`, `archive_issue`/`delete_issue`).
- Create: `pkg/adapter/github.go` — GitHub REST v3 adapter (`create_issue`, `create_pull_request`, `update_issue`, `create_branch`, protected-branch merge/force-push/delete-repo gates).
- Create: `pkg/adapter/webhook.go` — 3-endpoint HMAC-signed HTTP Webhook Custom Adapter Protocol (`/snapshot`, `/inverse`, `/rollback`).
- Modify: `pkg/bootstrap/bootstrap.go`, `cmd/monitoring/main.go`, `cmd/agent-undo/main.go`, `policy.example.json`, `.env.example` — wire all adapters and document optional env vars.

---

## Tasks

### Task 1: Shared Connector Infrastructure, `RiskEvaluator`, `ActionIDAwareRollback`, & Policy Precedence

**Files:**
- Create: `pkg/adapter/http_helpers.go`
- Modify: `pkg/adapter/adapter.go`
- Modify: `pkg/policy/policy.go`, `pkg/policy/rules.go`
- Modify: `pkg/service/intercept.go`, `pkg/service/rollback.go`, `pkg/mcp/remote.go`

**Interfaces:**
- Consumes: `pkg/retry`, `pkg/netutil`, `pkg/policy`, `pkg/adapter` (`SecretResolver` from Stage 2 Task 5)
- Produces:
  - `adapter.RiskAssessment` (`EscalateToApproval bool`, `Reason string`, `Summary map[string]any`, `ChannelID string`)
  - `adapter.RiskEvaluator` (`EvaluateRisk(ctx context.Context, toolName string, args json.RawMessage) (RiskAssessment, error)`)
  - `adapter.ActionIDAwareRollback` (`ExecuteRollbackWithActionID(ctx context.Context, actionID string, inversePlan json.RawMessage) error`)
  - `policy.Decision.IsExplicitRule bool`
  - `policy.SlackAdapterConfig`, `policy.HubSpotAdapterConfig`, `policy.StripeAdapterConfig`, `policy.LinearAdapterConfig`, `policy.GitHubAdapterConfig`, `policy.WebhookAdapterConfig`, and extended `policy.PostgresConfig`
  - `pkg/adapter/http_helpers.go` shared retry/JSON/form/MCP-result extraction helpers

- [ ] **Step 1: Add connector config structs and `IsExplicitRule` precedence to `pkg/policy`**

  Add `Slack`, `HubSpot`, `Stripe`, `Linear`, `GitHub`, and `WebhookAdapters` config structs (plus `PostgresConfig` threshold fields `MaxRows`, `RequireApprovalWithoutWhere`, `RequireApprovalOnDDL`, `SecretRef`) to `policy.Config` with strict validation (`validateWebhookAdapter` enforcing `https://` unless private allowed, bounded `timeout_seconds` 1–60 default 10, non-negative thresholds). Mark `Decision.IsExplicitRule = true` for `cfg.Rules` matches, and add an enabled-connector known-tool classification step evaluated *after* `cfg.Rules` and *before* fail-closed `DefaultClassification = IRREVERSIBLE`.

- [ ] **Step 2: Add `RiskEvaluator`, `ActionIDAwareRollback`, and `pkg/adapter/http_helpers.go`**

  Define both optional interfaces in `pkg/adapter/adapter.go` and update `Registry.ForPolicy` to construct all adapters in exact precedence order (`webhook` → `rest` → native SaaS → `filesystem` → `postgres` → custom → `generic`) while sharing `http.Client` and `SecretResolver`. Build `pkg/adapter/http_helpers.go` with bounded response reader (10 MiB), `pkg/retry` 429/5xx wrapper respecting `Retry-After`, tool-name normalizer (`stripe.create_refund` ↔ `stripe_create_refund`), and MCP `content[0].text` JSON extractor.

- [ ] **Step 3: Wire `RiskEvaluator` and `ActionIDAwareRollback` into intercept & rollback loops**

  In `JournalService.InterceptCall` and `mcp.RemoteInterceptor`: skip `EvaluateRisk` when `decision.IsExplicitRule && decision.Classification == policy.Irreversible`; otherwise invoke `EvaluateRisk` (when implemented) for `REVERSIBLE` calls and non-explicit `IRREVERSIBLE` SQL/connector calls, failing closed (`BLOCKED`) on error and escalating to `REQUIRE_APPROVAL` with `Summary` + optional `ChannelID` when `EscalateToApproval == true`. In `RollbackRun`/`RollbackToSeq` and remote local rollback, prefer `ExecuteRollbackWithActionID(ctx, action.ID, plan)` when implemented.

- [ ] **Step 4: Verify**

  Run: `make format && make lint && make build`
  Expected: Exit 0; `0 issues.`.

---

### Task 2: PostgreSQL / Supabase Threshold & Blast-Radius Upgrades (`pkg/adapter/postgres.go`)

**Files:**
- Modify: `pkg/adapter/postgres.go`

**Interfaces:**
- Consumes: `adapter.RiskEvaluator`, `adapter.SecretResolver`, `policy.PostgresConfig`, `pkg/netutil`
- Produces:
  - `(*Postgres).EvaluateRisk(ctx, toolName, args) (RiskAssessment, error)`
  - Optional per-org cloud Postgres DSN resolution via `SecretResolver` (`postgres.secret_ref` + `netutil.SSRFCheckedDialContext`) with short-lived connection handling for cloud web rollbacks, returning `ErrClientOnlyRollback` (mapped to `SKIPPED_CLIENT_ONLY`) when no cloud DSN is configured on multi-tenant server

- [ ] **Step 1: Implement `(*Postgres).EvaluateRisk` in `pkg/adapter/postgres.go`**

  Reuse the existing SQL parser helpers to inspect single-statement DML/DDL: escalate to `REQUIRE_APPROVAL` when (a) `UPDATE`/`DELETE` lacks a `WHERE` clause and `RequireApprovalWithoutWhere` is true, (b) `SELECT COUNT(*)` against the parsed `WHERE` clause exceeds `MaxRows` (default 50, capped by `maxSnapshotRows = 1000`), populating `Summary["rows_affected"]` and `Summary["table"]`, or (c) DDL (`DROP`/`TRUNCATE`/`ALTER`) matches `RequireApprovalOnDDL`. Fail closed on SQL parse or count errors.

- [ ] **Step 2: Support optional cloud Postgres rollback via `SecretResolver` in multi-tenant server mode**

  When `pool == nil` on `cmd/monitoring` and `cfg.SecretRef != ""`, resolve the per-org DSN via `SecretResolver` and dial with `netutil.SSRFCheckedDialContext` inside `ExecuteRollback` (closing the transient connection cleanly after the rollback transaction). When `pool == nil` and `cfg.SecretRef == ""`, return `adapter.ErrClientOnlyRollback` so `RollbackRun` records `SKIPPED_CLIENT_ONLY`.

- [ ] **Step 3: Verify**

  Run: `make format && make lint && make build`
  Expected: Exit 0; `0 issues.`.

---

### Task 3: Slack Outbound Guard Adapter (`pkg/adapter/slack.go`)

**Files:**
- Create: `pkg/adapter/slack.go`
- Modify: `pkg/adapter/adapter.go`

**Interfaces:**
- Consumes: `adapter.ConnectorAdapter`, `adapter.RiskEvaluator`, `adapter.SecretResolver`, `pkg/adapter/http_helpers.go`, `policy.SlackAdapterConfig`
- Produces:
  - `adapter.NewSlack(cfg policy.SlackAdapterConfig, client *http.Client, secrets SecretResolver) *Slack`

- [ ] **Step 1: Implement `pkg/adapter/slack.go`**

  Implement `CanHandle` (matching `cfg.ToolPatterns` or normalized `slack_*` defaults), `EvaluateRisk` (escalating posts to `ProtectedChannels` default `["#general", "#announcements"]`, external Slack Connect channels via `conversations.info` `is_ext_shared` when `RequireApprovalExternal` is true, or bulk DM calls when `RequireApprovalBulkDM` is true), `CaptureBeforeState` (recording target channel/thread or fetching prior message text via `conversations.history`/`conversations.replies` for `update_message`), `CaptureAfterState` (extracting returned `channel` + `ts`), `BuildInversePlan` (`chat.delete` for posts, `chat.update` for edits), and `ExecuteRollback` (verifying Slack's JSON `"ok": true` body flag and treating `"message_not_found"` as idempotent success).

- [ ] **Step 2: Wire `*Slack` into `Registry.ForPolicy`**

  Register `*Slack` in native SaaS precedence order when `cfg.Slack.Enabled` is true.

- [ ] **Step 3: Verify**

  Run: `make format && make lint && make build`
  Expected: Exit 0; `0 issues.`.

---

### Task 4: HubSpot CRM Adapter (`pkg/adapter/hubspot.go`)

**Files:**
- Create: `pkg/adapter/hubspot.go`
- Modify: `pkg/adapter/adapter.go`

**Interfaces:**
- Consumes: `adapter.ConnectorAdapter`, `adapter.RiskEvaluator`, `adapter.SecretResolver`, `pkg/adapter/http_helpers.go`, `policy.HubSpotAdapterConfig`
- Produces:
  - `adapter.NewHubSpot(cfg policy.HubSpotAdapterConfig, client *http.Client, secrets SecretResolver) *HubSpot`

- [ ] **Step 1: Implement `pkg/adapter/hubspot.go`**

  Support `contacts`, `deals`, and `companies` against `BaseURL` (default `https://api.hubapi.com`) using `Authorization: Bearer <token>`. Implement `EvaluateRisk` (escalating `gdpr_delete` / permanent purges and batch mutations with `len(inputs) > MaxBatchSize` default 10). Implement `CaptureBeforeState` / `CaptureAfterState` / `BuildInversePlan` / `ExecuteRollback` for:
  - `create_<object>`: capture created `id` → inverse `DELETE /crm/v3/objects/{object}/{id}` (404 treated as idempotent success).
  - `update_<object>`: minimal-property `GET /crm/v3/objects/{object}/{id}?properties=<modified_keys>` → inverse `PATCH` restoring exact prior values (sending `""` for previously unset keys).
  - `archive_<object>`: full key-property `GET` → inverse `POST /crm/v3/objects/{object}` recreating the record and logging `recreated_id` via `slog.InfoContext`.

- [ ] **Step 2: Wire `*HubSpot` into `Registry.ForPolicy`**

  Register `*HubSpot` in native SaaS precedence order when `cfg.HubSpot.Enabled` is true.

- [ ] **Step 3: Verify**

  Run: `make format && make lint && make build`
  Expected: Exit 0; `0 issues.`.

---

### Task 5: Stripe Adapter (`pkg/adapter/stripe.go`)

**Files:**
- Create: `pkg/adapter/stripe.go`
- Modify: `pkg/adapter/adapter.go`

**Interfaces:**
- Consumes: `adapter.ConnectorAdapter`, `adapter.RiskEvaluator`, `adapter.ActionIDAwareRollback`, `adapter.SecretResolver`, `pkg/adapter/http_helpers.go`, `policy.StripeAdapterConfig`
- Produces:
  - `adapter.NewStripe(cfg policy.StripeAdapterConfig, client *http.Client, secrets SecretResolver) *Stripe`

- [ ] **Step 1: Implement `pkg/adapter/stripe.go`**

  Use standard `net/http` + `pkg/retry` against `BaseURL` (default `https://api.stripe.com`) with `Authorization: Bearer <token>` and `application/x-www-form-urlencoded` writes. Implement `EvaluateRisk` escalating:
  - `create_refund` when `amount` is omitted (full refund) or `amount > MaxRefundCents` (default `5000`)
  - `create_charge` / `confirm_payment_intent` (when `RequireApprovalOnCharge`)
  - `cancel_subscription` (when `RequireApprovalOnCancelSub`)
  - `create_payout` (when `RequireApprovalOnPayout`)
  Populating `Summary` with `amount_cents`, `currency`, and target IDs.

- [ ] **Step 2: Implement snapshots, inverse plans, and idempotent rollback (`ActionIDAwareRollback`)**

  Support `create_customer` (`DELETE /v1/customers/{id}`), `update_customer` (`GET` → `POST` restoring `email`, `name`, `phone`, `description`, and `metadata` with explicit empty values for keys added during the call), `create_invoice` (`DELETE /v1/invoices/{id}` if `status == "draft"`, `POST /v1/invoices/{id}/void` if `status == "open"`), and `update_subscription` (`GET` → `POST` restoring prior item `price`/`quantity`/`metadata`). Attach `Idempotency-Key: undo-<action_id>` to every Stripe rollback write in `ExecuteRollbackWithActionID`.

- [ ] **Step 3: Wire `*Stripe` into `Registry.ForPolicy` and Verify**

  Register `*Stripe` when `cfg.Stripe.Enabled` is true.
  Run: `make format && make lint && make build`
  Expected: Exit 0; `0 issues.`.

---

### Task 6: Linear & GitHub Adapters (`pkg/adapter/linear.go`, `pkg/adapter/github.go`)

**Files:**
- Create: `pkg/adapter/linear.go`, `pkg/adapter/github.go`
- Modify: `pkg/adapter/adapter.go`

**Interfaces:**
- Consumes: `adapter.ConnectorAdapter`, `adapter.RiskEvaluator`, `adapter.SecretResolver`, `pkg/adapter/http_helpers.go`, `policy.LinearAdapterConfig`, `policy.GitHubAdapterConfig`
- Produces:
  - `adapter.NewLinear(cfg policy.LinearAdapterConfig, client *http.Client, secrets SecretResolver) *Linear`
  - `adapter.NewGitHub(cfg policy.GitHubAdapterConfig, client *http.Client, secrets SecretResolver) *GitHub`

- [ ] **Step 1: Implement `pkg/adapter/linear.go` (GraphQL over `net/http`)**

  Target `Endpoint` (default `https://api.linear.app/graphql`) with `Authorization: <token>`. Support `create_issue` (`issueArchive`), `update_issue` (GraphQL query snapshotting `title`, `description`, `state.id`, `assignee.id`, `priority`, `labels.nodes.id` → `issueUpdate`), `archive_issue` (`issueUnarchive`), and `delete_issue` (escalated via `EvaluateRisk` to `REQUIRE_APPROVAL`). Fail cleanly if GraphQL `errors` array is non-empty.

- [ ] **Step 2: Implement `pkg/adapter/github.go` (REST v3 over `net/http`, zero `google/go-github`)**

  Target `BaseURL` (default `https://api.github.com`) with `Authorization: Bearer <token>`, `Accept: application/vnd.github+json`, `X-GitHub-Api-Version: 2022-11-28`. Implement `EvaluateRisk` escalating `merge_pull_request` into `ProtectedBranches` (default `["main", "master"]`), `delete_repository`, `delete_branch` on a protected branch, and force-push operations (`force: true`). Implement reversible snapshots/undo for `create_issue` / `create_pull_request` (`PATCH` `{"state":"closed"}` + rollback comment), `update_issue` (`GET` → `PATCH` restoring `title`, `body`, `state`, `labels`, `assignees`), and `create_branch` (`DELETE /repos/{owner}/{repo}/git/refs/heads/{branch}`, treating 404/422 as idempotent success).

- [ ] **Step 3: Wire `*Linear` and `*GitHub` into `Registry.ForPolicy` and Verify**

  Register both when enabled in `policy.Config`.
  Run: `make format && make lint && make build`
  Expected: Exit 0; `0 issues.`.

---

### Task 7: HTTP Webhook Custom Adapter Protocol (`pkg/adapter/webhook.go`) & End-to-End Wiring

**Files:**
- Create: `pkg/adapter/webhook.go`
- Modify: `pkg/adapter/adapter.go`, `pkg/bootstrap/bootstrap.go`, `cmd/monitoring/main.go`, `cmd/agent-undo/main.go`, `policy.example.json`, `.env.example`

**Interfaces:**
- Consumes: `adapter.ConnectorAdapter`, `adapter.RiskEvaluator`, `adapter.ActionIDAwareRollback`, `adapter.SecretResolver`, `pkg/adapter/http_helpers.go`, `policy.WebhookAdapterConfig`
- Produces:
  - `adapter.NewWebhook(configs []policy.WebhookAdapterConfig, client *http.Client, secrets SecretResolver) *Webhook`
  - Complete Stage 3 wiring across `cmd/monitoring`, `cmd/agent-undo`, `policy.example.json`, and `.env.example`

- [ ] **Step 1: Implement `pkg/adapter/webhook.go`**

  Match configured `tool_prefix` routes. Sign every `POST` request with `X-AgentUndo-Timestamp: <unix_seconds>` and `X-AgentUndo-Signature: v1=<hex(hmac_sha256(secret, timestamp + "." + raw_body))>` (plus `X-AgentUndo-Action-ID: <action_id>` on `/rollback`) using the resolved secret and per-adapter `timeout_seconds` (default 10s). Implement:
  - `POST <endpoint>/snapshot` (used by `EvaluateRisk` / `CaptureBeforeState` — cache per-call response in context or avoid duplicate round-trip by returning `before_state` + `escalate_to_approval` + `escalation_reason`; fail closed on timeout or non-2xx)
  - `POST <endpoint>/inverse` (optional; if HTTP 404, pass `before_state` directly as `inverse_plan`)
  - `POST <endpoint>/rollback` (retry only 502/503/504/429; fail with truncated error snippet `<= 256` bytes on non-2xx or `"ok": false`)

- [ ] **Step 2: Wire Stage 3 adapters into `Registry.ForPolicy`, `cmd/monitoring`, `cmd/agent-undo`, `policy.example.json`, and `.env.example`**

  Register `*Webhook` first in `Registry.ForPolicy` (gated by `AllowConnector("webhook")` on Team plan when `BILLING_ENABLED=true`). Ensure `cmd/monitoring` injects `netutil.NewSSRFProtectedHTTPClient` + `KeystoreService` `SecretResolver`, while `cmd/agent-undo` injects default HTTP client + `EnvSecretResolver`. Document `SLACK_BOT_TOKEN`, `HUBSPOT_ACCESS_TOKEN`, `STRIPE_API_KEY`, `LINEAR_API_KEY`, and `GITHUB_TOKEN` in `.env.example` and add commented connector examples in `policy.example.json`.

- [ ] **Step 3: Final Verification**

  Run: `make format && make lint && make build`
  Expected: Exit 0; `0 issues.`; `bin/monitoring`, `bin/agent-undo`, and `bin/worker` all compile cleanly.
