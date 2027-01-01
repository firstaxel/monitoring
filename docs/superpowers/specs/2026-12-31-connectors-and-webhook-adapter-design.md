# Design: Native SaaS Connectors & HTTP Webhook Adapter Protocol (`pkg/adapter`)

**Date:** 2026-12-31  
**Status:** Approved  
**Builds On:** [2026-12-31-agent-undo-design.md](2026-12-31-agent-undo-design.md), [2026-12-31-platform-services-design.md](2026-12-31-platform-services-design.md), [2026-12-31-saas-roadmap-design.md](2026-12-31-saas-roadmap-design.md)

---

## 1. Intent & Why

Stage 0 established the `pkg/adapter.ConnectorAdapter` interface and four foundational adapters (`rest`, `filesystem`, `postgres`, `generic`). To convert startups running production AI agents onto the Pro (\$79/mo) and Team (\$249/mo) tiers, the proxy needs **deep, money-and-data-protecting rollback & approval behavior** for the highest-risk production systems—plus a **language-agnostic custom adapter protocol** so teams writing TypeScript, Python, Ruby, or Go can add internal-API undo without forking the Go proxy.

This spec covers **Stage 3**:
1. Shared connector infrastructure upgrades in `pkg/adapter` (credential resolution, SSRF-hardened HTTP client, plan entitlement checks, and adapter-level pre-flight risk escalation to `REQUIRE_APPROVAL`).
2. **PostgreSQL / Supabase** blast-radius & approval threshold upgrades on top of existing `pkg/adapter/postgres.go`.
3. **Five native SaaS connectors** (`slack`, `hubspot`, `stripe`, `linear`, `github`) built strictly on Go's standard `net/http` + `pkg/retry`.
4. **HTTP Webhook Custom Adapter Protocol** (`pkg/adapter/webhook.go`) for language-agnostic custom adapters.

---

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
- Keep all connectors in **open-source public `pkg/adapter`** (single Go repo, zero enterprise forks), gating paid connectors and custom webhook adapters exclusively via `billing.QuotaEnforcer` when `BILLING_ENABLED=true`.
- Reuse one uniform HTTP foundation across all external connectors: `netutil.NewSSRFProtectedHTTPClient` + `pkg/retry` (retrying only transient 429/5xx with `Retry-After` respect) + `adapter.SecretResolver` (backed by isolated `KeystoreService` / `keystore_db` on multi-tenant server; environment variables in local CLI / single-tenant mode).
- Enable **payload- and state-aware approval escalation** (e.g., Postgres `UPDATE`/`DELETE` affecting `> max_rows` or lacking a `WHERE` clause, Stripe refund `> max_refund_cents`, HubSpot batch `> max_batch_size`, Slack post to `#general`, GitHub merge to `main`) without duplicating policy logic across transports.
- Guarantee **idempotent, safe rollbacks** (including `Idempotency-Key: undo-<action_id>` on every Stripe rollback write and clear journal notes when an API assigns a new ID on recreation such as HubSpot unarchive).
- Deliver language-agnostic custom adapters via a 3-endpoint HMAC-signed JSON HTTP protocol (`/snapshot`, `/inverse`, `/rollback`) that a future thin TypeScript/Python SDK can wrap verbatim.

### Non-Goals
- Read-only SaaS connectors (Brave Search, Exa, Context7, etc.) — no rollback value.
- Long-tail enterprise connectors (Salesforce, Shopify, NetSuite, Jira, Zendesk, AWS/Terraform, Snowflake) — Year 1 expansion.
- Publishing the TypeScript/Python `defineAdapter` wrapper SDK packages — Post-MVP (this spec defines the exact wire protocol they will wrap).
- Cross-system Saga coordination or state-drift merge UI — Year 1.

### Anti-Goals
- **Third-party Go SDK bloat or archived SDK dependencies:** Never pull in `google/go-github` (archived Dec 31, 2026) or heavy SaaS SDKs when standard `net/http` covers the exact endpoints cleanly and shares SSRF/retry/timeout guarantees.
- **Leaking tenant secrets or reading server `os.Getenv` in multi-tenant mode:** When `AUTH_MODE=enforced` and `ALLOW_SERVER_LOCAL_ADAPTERS=false`, connectors on `cmd/monitoring` MUST resolve credentials exclusively via `SecretResolver` (`KeystoreService` / `keystore_db`), never from process environment variables.
- **Duplicate financial mutations on rollback retry:** Every Stripe rollback HTTP write MUST carry `Idempotency-Key: undo-<action_id>`.
- **Polluting `os.Stdout` in `cmd/agent-undo`:** All connector logs use `slog.*Context` routed to `os.Stderr` in proxy mode.

---

## 3. Constraints

- **Existing Interfaces:** Preserve `adapter.ConnectorAdapter` (`Name`, `CanHandle`, `CaptureBeforeState`, `CaptureAfterState`, `BuildInversePlan`, `ExecuteRollback`), `Describer`, `Toggleable`, and `Registry.ForPolicy(cfg)`.
- **Additive Policy Config:** Extend `policy.Config` (`pkg/policy/policy.go`) with optional connector config structs (`Slack`, `HubSpot`, `Stripe`, `Linear`, `GitHub`, `WebhookAdapters`) so existing `policy.json` files remain 100% valid (`DisallowUnknownFields` still enforced).
- **SSRF & Timeouts:** All outbound HTTP calls (native connectors and custom webhook adapters) enforce bounded request timeouts (default 15s for snapshots, 30s for rollbacks), response size caps (10 MiB), and SSRF IP filtering on `cmd/monitoring`.
- **Verification:** Per `AGENTS.md`, verify with `make generate`, `make format`, `make lint`, and `make build` (no test suites unless explicitly requested).

---

## 4. Approaches Considered

| Approach | Summary | Trade-offs |
|---|---|---|
| **1. Standard `net/http` Native Adapters + Optional `RiskEvaluator` Interface + 3-Endpoint HTTP Webhook Adapter *(Selected)*** | Implement all 5 SaaS connectors + `webhook` inside `pkg/adapter` using standard `net/http`, `pkg/retry`, and `SecretResolver`. Add an optional `adapter.RiskEvaluator` interface (`EvaluateRisk(ctx, toolName, args)`) so adapters can escalate specific calls (row counts, dollar amounts, protected branches) to `REQUIRE_APPROVAL` cleanly during `InterceptCall`. | Zero heavy SDK dependencies; uniform SSRF/retry/idempotency behavior; works identically in local CLI and multi-tenant server; language-agnostic custom adapters from day one. |
| **2. Official Vendor Go SDKs (`stripe-go`, `go-github`, etc.)** | Use each vendor's Go client library inside `pkg/adapter`. | Faster initial struct typing for Stripe, but adds heavy dependency surface, inconsistent retry/SSRF transport hooks, and archived-library churn (`google/go-github`). |
| **3. Generic REST Config (`policy.RESTAdapterConfig`) Only** | Avoid native Go connectors and express Stripe/HubSpot/Linear/GitHub purely through `rest_adapters` JSON mappings. | Less Go code, but cannot express GraphQL (Linear), minimal-property query building (HubSpot), draft-vs-finalized branching (Stripe invoices), `Idempotency-Key` headers, or payload-aware approval gates. |

---

## 5. System Design

### 5.1 Shared Connector Infrastructure (`pkg/adapter`)

#### Optional Adapter Interfaces (Non-Breaking Extensions)
Keep `ConnectorAdapter` unchanged and introduce two optional interfaces checked via type assertion inside `JournalService.InterceptCall` and `RollbackRun`:

1. **`RiskEvaluator` *(my call — keeps `ConnectorAdapter` backwards-compatible)*:**
   ```go
   type RiskAssessment struct {
       EscalateToApproval bool
       Reason             string
       Summary            map[string]any // e.g., {"amount_cents": 12500, "rows_affected": 42}
       ChannelID          string         // optional override for Team channel routing
   }

   type RiskEvaluator interface {
       EvaluateRisk(ctx context.Context, toolName string, args json.RawMessage) (RiskAssessment, error)
   }
   ```
   - Called during `InterceptCall` after policy classification (for `REVERSIBLE` calls, or when a policy rule doesn't already hard-block). If `EscalateToApproval` is true, the call transitions to the `REQUIRE_APPROVAL` flow carrying `Summary` into the Slack Block Kit card and `approval_db` record.
   - If `EvaluateRisk` returns an error (e.g., cannot count rows or parse required threshold argument), fail closed (`BLOCKED`).

2. **`ActionIDAwareRollback` *(my call — gives Stripe deterministic `undo-<action_id>` idempotency without breaking existing adapters)*:**
   ```go
   type ActionIDAwareRollback interface {
       ExecuteRollbackWithActionID(ctx context.Context, actionID string, inversePlan json.RawMessage) error
   }
   ```
   - `RollbackRun` / `RollbackToSeq` checks for `ActionIDAwareRollback` first and passes `action.ID`; adapters that don't implement it continue using `ExecuteRollback(ctx, inversePlan)`.

#### Policy Classification Precedence vs Enabled Connectors & `RiskEvaluator` *(builder-check call)*
`policy.Decision` gains `IsExplicitRule bool` so the intercept loop strictly separates **explicit user hard-blocks** from built-in/SQL/default classifications:
1. **Explicit user rules (`cfg.Rules`) always win first:** An explicit `IRREVERSIBLE` rule in `cfg.Rules` is an un-overridable hard block (`RiskEvaluator` is skipped).
2. **Enabled connector defaults:** When a native connector (`stripe`, `hubspot`, `linear`, `github`, `slack`) or `webhook_adapter` is explicitly enabled in `policy.Config`, `pkg/policy.Engine.Classify` checks its built-in known-tool table (mapping known reads → `READ_ONLY`, known reversible writes → `REVERSIBLE`, and known high-risk operations like `stripe_create_charge` / `github_delete_repository` / `hubspot_gdpr_delete` → `REQUIRE_APPROVAL`) *after* `cfg.Rules` and *before* fail-closed `DefaultClassification = IRREVERSIBLE`. Unrecognized tools still fail closed.
3. **`RiskEvaluator` escalation:** For `REVERSIBLE` calls — and for SQL `IRREVERSIBLE` DDL statements when `Postgres.RequireApprovalOnDDL` is true and no explicit `cfg.Rules` blocked them — the matched adapter's `EvaluateRisk` may escalate the decision to `REQUIRE_APPROVAL` (carrying `Summary` into the Slack card). `RiskEvaluator` can **never** downgrade an explicit `cfg.Rules` `IRREVERSIBLE` block.

#### Credential Resolution (`adapter.SecretResolver`) & Hybrid `--server` Topology *(user decision 1A)*
- **Local CLI / `--server` live snapshots (`cmd/agent-undo` or `ALLOW_SERVER_LOCAL_ADAPTERS=true`):** Resolves from configured `auth_env` environment variables (`STRIPE_API_KEY`, `HUBSPOT_ACCESS_TOKEN`, `LINEAR_API_KEY`, `GITHUB_TOKEN`, `SLACK_BOT_TOKEN`, `TARGET_DATABASE_URL`, or custom webhook `secret_env`) for zero-latency local snapshots.
- **Multi-tenant cloud web rollback (`cmd/monitoring` with `AUTH_MODE=enforced` and `ALLOW_SERVER_LOCAL_ADAPTERS=false`):** Resolves `secret_ref` (including optional `secret_ref` on `policy.RESTAdapterConfig` and optional cloud Postgres/Supabase DSN `postgres.secret_ref`) exclusively from **`KeystoreService` (`keystore_db`, envelope-encrypted & access-audited)** scoped to `(org_id, environment)`. Never falls back to `os.Getenv`. For `postgres`, if no cloud `secret_ref` is stored (local/private DB), cloud rollback returns `SKIPPED_CLIENT_ONLY` so the developer executes rollback locally via `agent-undo rollback --server`.

#### Registry Precedence Order (`Registry.ForPolicy`)
1. Configured `webhook` custom adapters (exact/prefix match on user-registered custom tools)
2. Configured `rest` route mappings (exact `tool_name` match)
3. Native SaaS connectors: `stripe`, `hubspot`, `linear`, `github`, `slack` (each active only when enabled in `policy.Config` or matching configured tool prefixes/names)
4. `filesystem`
5. `postgres` (when `TARGET_DATABASE_URL` / target pool or cloud `postgres.secret_ref` is configured)
6. Any programmatically registered custom adapters
7. `generic` fallback (always last; logs payloads, enforces policy & blast-radius caps, returns `nil` inverse plan)

#### Plan Entitlement Gate (`BILLING_ENABLED=true`) *(builder-check call)*
- When `BILLING_ENABLED=true`, `PolicyService.UpdatePolicy` (on save) and `IngestService.GetEffectivePolicy` (on fetch, catching plan downgrades) plus `JournalService.InterceptCall` check `QuotaEnforcer.AllowConnector(ctx, orgID, adapterName)`:
  - **Free:** `postgres`, `filesystem`, `rest`, `generic`
  - **Pro (\$79/mo):** + `stripe`, `hubspot`, `linear`, `github`, `slack`
  - **Team (\$249/mo):** + `webhook` (custom HTTP webhook adapters)
- When `BILLING_ENABLED=false`, `NoopQuotaEnforcer` allows all connectors unconditionally.

---

### 5.2 Connector 1: PostgreSQL / Supabase Upgrades (`pkg/adapter/postgres.go`)

Builds directly on the existing row-level snapshot & transactional SQL rollback implementation in `pkg/adapter/postgres.go`:
- **New `policy.PostgresConfig` fields:**
  - `MaxRows int` (default `50`; `0` disables row-count escalation up to hard `maxSnapshotRows = 1000`)
  - `RequireApprovalWithoutWhere bool` (default `true`)
  - `RequireApprovalOnDDL bool` (default `true` — escalates `DROP`, `TRUNCATE`, `ALTER` to `REQUIRE_APPROVAL` instead of only hard-blocking when configured; default fail-closed `IRREVERSIBLE` still applies when approval mode is unavailable)
- **`EvaluateRisk` behavior:**
  - Parses single-statement SQL using existing parser helpers.
  - Escalates to `REQUIRE_APPROVAL` when: (a) statement is `UPDATE`/`DELETE` with no `WHERE` clause and `RequireApprovalWithoutWhere` is true; (b) `SELECT COUNT(*)` for the `WHERE` predicate exceeds `MaxRows` (returns exact `rows_affected` in `Summary`); or (c) DDL matches `RequireApprovalOnDDL`.
- **Snapshot & Rollback:** Preserves existing `SELECT *` row snapshots, explicit/RETURNING PK tracking, and single-transaction parameterized inverse SQL (`INSERT` / `UPDATE` / `DELETE`).

---

### 5.3 Connector 2: Slack Outbound Guard (`pkg/adapter/slack.go`)

*(Slack's HITL Approval Gate webhook receiver and Block Kit sender live in Stage 2 `pkg/notify` + `pkg/handler/slack.go`; this adapter guards **agent-initiated outbound Slack tool calls**.)*
- **API:** `https://slack.com/api/` via `net/http` + `pkg/retry` (`Authorization: Bearer <SLACK_BOT_TOKEN>`).
- **Config (`policy.SlackAdapterConfig`):**
  - `Enabled bool`, `ToolPatterns []string` (defaults: `slack_post_message`, `slack_reply_thread`, `slack_send_dm`, `slack_delete_message`, `slack_*`)
  - `ProtectedChannels []string` (default: `["#general", "#announcements"]` + any external Slack Connect channel IDs/prefixes)
  - `RequireApprovalExternal bool` (default `true`), `RequireApprovalBulkDM bool` (default `true`)
  - `SecretRef` / `AuthEnv` (default `SLACK_BOT_TOKEN`)
- **Risk Escalation (`EvaluateRisk`):**
  - Escalates to `REQUIRE_APPROVAL` for posts to `ProtectedChannels`, external Slack Connect channels (`is_ext_shared` via `conversations.info` or configured list), or bulk DM tools.
- **Reversible Snapshot & Undo (internal/private channels):**
  - `CaptureBeforeState`: records target `channel` and `thread_ts` (no prior message exists for new posts; for `chat.update`, fetches existing message text via `conversations.history` / `conversations.replies`).
  - `CaptureAfterState`: extracts returned `channel` and message `ts` from the tool result.
  - `BuildInversePlan`: for `post_message` → `chat.delete` (`{channel, ts}`); for `update_message` → `chat.update` restoring prior `text`/`blocks`.
  - `ExecuteRollback`: calls `POST https://slack.com/api/chat.delete` (or `chat.update`) and checks Slack's `"ok": true` body flag (treating `"message_not_found"` as already-undone idempotent success).

---

### 5.4 Connector 3: HubSpot CRM (`pkg/adapter/hubspot.go`)

- **API:** HubSpot CRM v3 (`https://api.hubapi.com/crm/v3/objects/{object}`) via `net/http` + `pkg/retry` (`Authorization: Bearer <HUBSPOT_ACCESS_TOKEN>`).
- **Supported Objects:** `contacts`, `deals`, `companies`.
- **Config (`policy.HubSpotAdapterConfig`):**
  - `Enabled bool`, `ToolPatterns []string` (defaults: `hubspot_*`), `MaxBatchSize int` (default `10`), `BaseURL string` (overridable for mocks/EU region `https://api-eu1.hubapi.com`), `SecretRef` / `AuthEnv` (default `HUBSPOT_ACCESS_TOKEN`).
- **Risk Escalation (`EvaluateRisk`):**
  - Escalates to `REQUIRE_APPROVAL` for `gdpr_delete` / permanent purge tools, or any batch mutation (`batch_update_*`, `batch_archive_*`, or `inputs` array length `> MaxBatchSize`).
- **Reversible Snapshot & Undo:**
  - `create_<object>`: `before_state = nil`; capture created object `id` from `after_state`; inverse plan = `DELETE /crm/v3/objects/{object}/{id}` (archives created record; HTTP 404 treated as idempotent success).
  - `update_<object>`: extract modified property keys from `args.properties`, snapshot via `GET /crm/v3/objects/{object}/{id}?properties=<comma_separated_keys>` (minimal property fetch for clean diffs); inverse plan = `PATCH /crm/v3/objects/{object}/{id}` restoring exact prior property values (including empty string for previously unset properties).
  - `archive_<object>` (soft delete): snapshot key properties via `GET /crm/v3/objects/{object}/{id}`; inverse plan = `POST /crm/v3/objects/{object}` recreating the record with captured properties and logging a structured note (`recreated_id`) in rollback output since HubSpot assigns a new object ID on recreation.

---

### 5.5 Connector 4: Stripe (`pkg/adapter/stripe.go`)

- **API:** Stripe REST API v1 (`https://api.stripe.com/v1`) via standard `net/http` + `pkg/retry` (`Authorization: Bearer <STRIPE_API_KEY>`, form-encoded writes per Stripe API).
- **Config (`policy.StripeAdapterConfig`):**
  - `Enabled bool`, `ToolPatterns []string` (defaults: `stripe_*`)
  - `MaxRefundCents int64` (default `5000` = \$50; `0` requires approval on all refunds)
  - `RequireApprovalOnCharge bool` (default `true`), `RequireApprovalOnCancelSub bool` (default `true`), `RequireApprovalOnPayout bool` (default `true`)
  - `BaseURL string` (default `https://api.stripe.com`), `SecretRef` / `AuthEnv` (default `STRIPE_API_KEY`)
- **Risk Escalation (`EvaluateRisk`):**
  - Escalates to `REQUIRE_APPROVAL` for:
    - `create_refund` when `amount` is omitted (full refund) or `amount > MaxRefundCents`
    - `create_charge` / `confirm_payment_intent` (when `RequireApprovalOnCharge`)
    - `cancel_subscription` (when `RequireApprovalOnCancelSub`)
    - `create_payout` (when `RequireApprovalOnPayout`)
  - Populates `Summary` with `amount_cents`, `currency`, `customer_id` / `payment_intent` for the Slack approval card.
- **Reversible Snapshot & Compensating Undo:**
  - `create_customer`: capture created `id` → inverse: `DELETE /v1/customers/{id}`.
  - `update_customer`: snapshot `GET /v1/customers/{id}` → inverse: `POST /v1/customers/{id}` restoring exact prior `email`, `name`, `phone`, `description`, and `metadata` (explicitly clearing added metadata keys with empty value per Stripe API).
  - `create_invoice`: capture created `id` and `status` → inverse: `DELETE /v1/invoices/{id}` if `status == "draft"`, or `POST /v1/invoices/{id}/void` if `status == "open"` (finalized).
  - `update_subscription`: snapshot `GET /v1/subscriptions/{id}` → inverse: `POST /v1/subscriptions/{id}` restoring prior item `price`/`quantity` and `metadata`.
- **Mandatory Idempotency:** Implements `ActionIDAwareRollback`; attaches `Idempotency-Key: undo-<action_id>` to every Stripe rollback write request.

---

### 5.6 Connector 5: Linear (`pkg/adapter/linear.go`)

- **API:** Linear GraphQL API (`https://api.linear.app/graphql`) via standard `net/http` + `pkg/retry` (`Authorization: <LINEAR_API_KEY>`).
- **Config (`policy.LinearAdapterConfig`):**
  - `Enabled bool`, `ToolPatterns []string` (defaults: `linear_*`), `Endpoint string` (default `https://api.linear.app/graphql`), `SecretRef` / `AuthEnv` (default `LINEAR_API_KEY`).
- **Reversible Snapshot & Undo:**
  - `create_issue`: capture created issue `id` → inverse: GraphQL `mutation { issueArchive(id: $id) { success } }`.
  - `update_issue`: snapshot via GraphQL query fetching `title`, `description`, `state { id }`, `assignee { id }`, `priority`, `labelIds` (via `labels { nodes { id } }`) → inverse: `mutation { issueUpdate(id: $id, input: $prior) { success } }`.
  - `archive_issue` / `delete_issue`: snapshot issue fields; for archive → inverse `issueUnarchive(id: $id)`; for permanent delete → escalate via `EvaluateRisk` to `REQUIRE_APPROVAL`.

---

### 5.7 Connector 6: GitHub (`pkg/adapter/github.go`)

- **API:** GitHub REST API v3 (`https://api.github.com`) via standard `net/http` + `pkg/retry` (`Authorization: Bearer <GITHUB_TOKEN>`, `Accept: application/vnd.github+json`, `X-GitHub-Api-Version: 2022-11-28`). Zero dependency on archived `google/go-github`.
- **Config (`policy.GitHubAdapterConfig`):**
  - `Enabled bool`, `ToolPatterns []string` (defaults: `github_*`), `ProtectedBranches []string` (default: `["main", "master"]`), `BaseURL string` (default `https://api.github.com`), `SecretRef` / `AuthEnv` (default `GITHUB_TOKEN`).
- **Risk Escalation (`EvaluateRisk`):**
  - Escalates to `REQUIRE_APPROVAL` for `merge_pull_request` targeting a branch in `ProtectedBranches`, `delete_repository`, `delete_branch` on a protected branch, or `push_files` / `update_ref` with `force: true`.
- **Reversible Snapshot & Undo:**
  - `create_issue` / `create_pull_request`: capture `owner`, `repo`, `number` → inverse: `PATCH /repos/{owner}/{repo}/issues/{number}` (or `/pulls/{number}`) with `{"state":"closed"}` + `POST /repos/{owner}/{repo}/issues/{number}/comments` noting automated rollback.
  - `update_issue`: snapshot via `GET /repos/{owner}/{repo}/issues/{number}` (`title`, `body`, `state`, `labels`, `assignees`) → inverse: `PATCH` restoring exact prior fields.
  - `create_branch`: capture `owner`, `repo`, `ref` → inverse: `DELETE /repos/{owner}/{repo}/git/refs/heads/{branch}` (HTTP 422/404 treated as idempotent success if already deleted).

---

### 5.8 Connector 7: HTTP Webhook Custom Adapter Protocol (`pkg/adapter/webhook.go`)

Provides language-agnostic extensibility for internal company APIs (and serves as the wire protocol for the future `@agent-undo/sdk` TypeScript/Python wrapper):

#### Configuration (`policy.WebhookAdapterConfig`)
```json
{
  "webhook_adapters": [
    {
      "name": "internal-billing",
      "tool_prefix": "billing_",
      "endpoint": "https://api.company.com/agent-undo",
      "secret_ref": "internal_billing_webhook_secret",
      "secret_env": "INTERNAL_BILLING_WEBHOOK_SECRET",
      "timeout_seconds": 10
    }
  ]
}
```
- Validated strictly by `pkg/policy`: non-empty unique `name`, non-empty `tool_prefix`, `https://` `endpoint` (or `http://` only when `ALLOW_PRIVATE_WEBHOOKS=true`), bounded `timeout_seconds` (1–60s, default 10s).

#### 3-Endpoint Signed JSON Contract
All requests use `POST`, `Content-Type: application/json`, SSRF-hardened `http.Client`, and HMAC-SHA256 headers:
- `X-AgentUndo-Timestamp: <unix_seconds>`
- `X-AgentUndo-Signature: v1=<hex(hmac_sha256(secret, timestamp + "." + raw_body))>`
- `X-AgentUndo-Action-ID: <action_id>` (on `/rollback`)

| Route | Request JSON | Expected 2xx Response JSON |
|---|---|---|
| `POST <endpoint>/snapshot` | `{"tool": "...", "args": {...}, "run_id": "..."}` | `{"before_state": <any JSON>, "escalate_to_approval": false, "escalation_reason": ""}` |
| `POST <endpoint>/inverse` *(optional; if omitted or 404, proxy passes `before_state` directly as inverse plan)* | `{"tool": "...", "args": {...}, "before_state": <any>, "after_state": <any>}` | `{"inverse_plan": <any JSON>}` |
| `POST <endpoint>/rollback` | `{"action_id": "...", "tool": "...", "inverse_plan": <any>, "before_state": <any>}` | `{"ok": true, "message": "..."}` |

- **Failure Semantics:** Non-2xx or timeout on `/snapshot` fails closed (`BLOCKED`, never forwards the tool call). Non-2xx or timeout on `/rollback` halts rollback with `ROLLBACK_FAILED` and records truncated error snippet (`<= 256` bytes).
- **No retries on `/rollback` unless 502/503/504/429**, always carrying `X-AgentUndo-Action-ID` so customer endpoints can deduplicate idempotently.

---

## 6. Configuration

New environment variables (synced to `.env.example` when implemented; all optional — only needed in local CLI mode when using the corresponding connector):
- `SLACK_BOT_TOKEN` (also shared with Stage 2 Slack notifications/approvals)
- `HUBSPOT_ACCESS_TOKEN`
- `STRIPE_API_KEY` (distinct from `STRIPE_SECRET_KEY` used for SaaS billing in `billing_db` so customers' own Stripe keys never collide with platform billing keys!)
- `LINEAR_API_KEY`
- `GITHUB_TOKEN`

*(On multi-tenant `cmd/monitoring`, per-org tokens and optional cloud Postgres DSNs live envelope-encrypted in `KeystoreService` / `keystore_db` via `SecretResolver`, never in process env vars.)*

---

## 7. What's Left to the Builder

- Exact tool-name alias tables per connector (supporting both `stripe_create_refund` and `stripe.create_refund` / MCP server prefix variants cleanly via normalized matching).
- Exact JSON extraction helpers for nested MCP `content[0].text` tool results when capturing newly created IDs (`CaptureAfterState`).
- Exact helper layout inside `pkg/adapter/http_helpers.go` for shared JSON/form encoding, bounded response reads, and error snippet truncation.
