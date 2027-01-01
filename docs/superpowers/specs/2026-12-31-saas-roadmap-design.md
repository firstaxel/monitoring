# Design: SaaS Product Roadmap & Spec Map (`monitoring` / `agent-undo`)

**Date:** 2026-12-31  
**Status:** Approved  
**Builds On:** [2026-12-31-agent-undo-design.md](2026-12-31-agent-undo-design.md), [2026-12-31-platform-services-design.md](2026-12-31-platform-services-design.md)

---

## 1. Intent & Why

The core deterministic rollback proxy and modular Connect-Go control plane are already implemented on `main` (`4bad3f4`). Turning `agent-undo` from a solo developer's local safety tool into a paid SaaS business (\$79–\$249/mo MVP, scaling toward enterprise governance) requires organizing the raw product vision in `FUTURE.txt` alongside the existing platform architecture into an executable, dependency-ordered sequence of buildable specs—without adding unnecessary latency to the hot path or prematurely building enterprise features before MVP validation.

This document is the **single master map** linking every completed, active, and future stage so builders always know what is already built, what to build next, and what is intentionally deferred.

---

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
- Unify `FUTURE.txt` and existing specs into one coherent open-core progression: free local OSS CLI as the bottom-up growth engine, hosted control plane + Slack approvals + retention + revenue connectors as the paid SaaS conversion triggers.
- Preserve **low-latency execution** in the initial SaaS MVP: keep `agent-undo --server` running beside the agent (local laptop or same-pod sidecar) with local policy version caching and async `READ_ONLY` ingest, deferring a hosted HTTP MCP relay hop until serverless/cloud-only MCP clients require it.
- Keep **all adapters in open-source `pkg/adapter`** (single Go repo, zero commercial forks), enforcing plan feature gates only when `BILLING_ENABLED=true`.
- Keep every active MVP stage backed by a self-contained technical spec and implementation plan, while capturing post-MVP and multi-year capabilities as clearly scoped horizon milestones.

### Non-Goals
- Writing detailed code-level specs today for Post-MVP / Years 1–5 features (Hosted HTTP MCP Gateway, Cross-System Sagas, State Drift UI, BYOC, Token Vault, Ephemeral State Branching) — those will be specced one stage at a time when reached.
- Writing frontend TypeScript/React dashboard UI code in this Go repository (consumed separately via Buf-generated Connect-Web clients).
- Adding automated test suites unless explicitly requested (per `AGENTS.md`).

### Anti-Goals
- **Breaking stdio framing for local approvals:** `agent-undo proxy` owns `stdin`/`stdout` for MCP JSON-RPC frames; never attempt terminal prompts on stdio. Headless local SQLite mode fails closed (`BLOCKED`) on `REQUIRE_APPROVAL`.
- **Adding proxy-hop latency prematurely:** Do not force local/sidecar agents through an extra hosted HTTP MCP relay before serverless MCP demand warrants it.
- **Single-instance in-memory approval state on SaaS:** Never rely solely on an in-process `sync.Map` for SaaS approvals; always back approvals with `approval_db` + `pkg/events` so multiple `cmd/monitoring` replicas coordinate cleanly.

---

## 3. Constraints

- **Toolchain & Layout:** Go `1.27.2`, `pkg/` package structure, `AGENTS.md` logging (`slog` typed attributes + `*Context` + `snake_case` + lowercase messages), error wrapping (`%w`), and non-test verification (`make generate`, `make format`, `make lint`, `make build`).
- **Database-per-Service:** `policy_db`, `journal_db`, `auth_db`, `keystore_db`, `notification_db`, `billing_db`, `approval_db` — zero cross-database SQL joins.
- **Open-Core Cleanliness:** `BILLING_ENABLED=false` (default) runs with zero Stripe keys, zero `billing_db`, and `NoopQuotaEnforcer`; `NATS_URL` and `REDIS_URL` remain optional with clean in-process fallbacks.

---

## 4. Approaches Considered

| Approach | Summary | Trade-offs |
|---|---|---|
| **1. Unified Control-Plane Extension on Existing Modular Services + Defer Hosted HTTP MCP Gateway *(Selected)*** | Extend `cmd/monitoring`, `cmd/agent-undo`, and `cmd/worker` with Blast-Radius + Slack Approvals (Stage 2) and Native Connectors + HTTP Webhook Adapter Protocol (Stage 3) inside `pkg/`. Defer Hosted Streamable HTTP MCP Gateway to Post-MVP to keep request latency minimal and ship MVP faster. | Zero new binaries or extra network hops; single Go repo; identical policy/adapter behavior across local and cloud; cleanly allows extracting a `cmd/gateway` or adding `/mcp/v1/{target_slug}` later with zero rewrites. |
| **2. Separate Edge `cmd/gateway` Binary from Day 1** | Keep `cmd/monitoring` as internal control plane and run a 4th edge binary for Hosted HTTP MCP + Slack/Stripe webhooks calling `cmd/monitoring` over Connect-Go. | Independent edge scaling immediately, but adds deployment/Compose complexity and an extra internal RPC hop before traffic demands it. |
| **3. External Sidecar Connector Processes (gRPC / `go-plugin`)** | Run native and custom connectors as external sidecar processes over gRPC/HTTP. | Process isolation per connector, but breaks single-binary `agent-undo` UX and duplicates what the HTTP Webhook Custom Adapter Protocol already solves cleanly. |

---

## 5. Master Execution Roadmap & Spec Map

### Active Build Sequence (Now → SaaS MVP Launch)

| Stage | Scope | Spec Document | Action Plan | Status |
|---|---|---|---|---|
| **Stage 0** | Core Go MCP stdio proxy (`cmd/agent-undo`), Connect-Go server (`cmd/monitoring`), `policy_db`, `journal_db`, base adapters (`rest`, `filesystem`, `postgres`, `generic`) | [2026-12-31-agent-undo-design.md](2026-12-31-agent-undo-design.md) | [2026-12-31-agent-undo.md](../plans/2026-12-31-agent-undo.md) | **Done (`main` @ `4bad3f4`)** |
| **Stage 1** | **Wave 1 — OSS Zero-Server Local Mode:** Pure-Go SQLite (`modernc.org/sqlite`), `agent-undo init`, embedded auto-migrations (`pkg/db/migrate`), OSS hygiene (`LICENSE`, `README.md`, `.goreleaser.yaml`) | [2026-12-31-platform-services-design.md](2026-12-31-platform-services-design.md) (Section 6.2) | [2026-12-31-platform-services.md](../plans/2026-12-31-platform-services.md) (Tasks 1–3) | **Specced & Planned** |
| **Stage 2** | **Wave 2 — SaaS Control Plane + MVP Conversion Gates:** `AuthService`, isolated `KeystoreService` (`keystore_db`, envelope encryption + decrypt audit log), low-latency `--server` `IngestService` (with DB-backed rollback leases), NATS `cmd/worker`, Notifications/Email + Slack OAuth v2, Stripe Billing (Free / Pro \$79 / Team \$249 + 3/30/90d retention), Redis, OTel, **Blast-Radius & Environment-Specific Policies**, **Bulk Rollback**, and **Slack Interactive Approvals** (`approval_db` + `POST /webhooks/slack/interactions`) | [2026-12-31-platform-services-design.md](2026-12-31-platform-services-design.md) (Section 6.3) | [2026-12-31-platform-services.md](../plans/2026-12-31-platform-services.md) | **Specced & Planned** |
| **Stage 3** | **Native SaaS Connectors & Custom Webhook Adapter Protocol:** Postgres threshold/blast-radius upgrades, Slack outbound guard, HubSpot CRM, Stripe, Linear, GitHub, and `pkg/adapter/webhook` (`/snapshot`, `/inverse`, `/rollback`) | [2026-12-31-connectors-and-webhook-adapter-design.md](2026-12-31-connectors-and-webhook-adapter-design.md) | [2026-12-31-connectors-and-webhook-adapter.md](../plans/2026-12-31-connectors-and-webhook-adapter.md) | **Specced & Planned** |
| **Stage 4** | **Wave 3 — Scale Storage & Compliance:** S3/R2 large snapshot offload (`pkg/storage`) and async CSV/JSON compliance audit exports + SIEM streaming (`pkg/export`) | [2026-12-31-platform-services-design.md](2026-12-31-platform-services-design.md) (Section 6.4) | [2026-12-31-platform-services.md](../plans/2026-12-31-platform-services.md) (Tasks 15–16) | **Specced & Planned** |

---

### Monetization & Open-Core Conversion Model (Enforced When `BILLING_ENABLED=true`)

The three primary conversion triggers from Free to Paid are **(1) Slack 1-Click Approval Gates**, **(2) 3-Day Cloud Log Retention**, and **(3) Revenue Connectors (Stripe & HubSpot)**:

| Capability | Free (OSS CLI + Hobby Cloud) | Pro (\$79 / mo) | Team (\$249 / mo) |
|---|---|---|---|
| **Local CLI & SQLite Undo** | Unlimited | Unlimited | Unlimited |
| **Hosted Cloud Actions / mo** | 1,000 | 25,000 | 150,000 |
| **Cloud Snapshot Retention** | 3 days | 30 days | 90 days |
| **Seats / Members** | 1 | Up to 5 | Up to 20 |
| **Cloud-Enabled Connectors** | `postgres`, `filesystem`, `rest`, `generic` | + Native SaaS (`stripe`, `hubspot`, `linear`, `github`, `slack`) | + Custom HTTP Webhook Adapters |
| **Human-in-the-Loop Approvals** | Fail-closed locally (`BLOCKED`) | Slack & Dashboard 1-Click Approvals | + Multi-Approver & Channel-Routed Rules |
| **Blast-Radius Rules** | Manual `policy.json` | Dashboard UI Policy Builder | + Environment-Specific Policies |
| **Rollback Execution** | Local CLI | 1-Click Cloud Web Rollback | + Bulk Rollback & Audit Export (CSV/JSON) |

*(All adapters ship in open-source `pkg/adapter`; solo developers running locally or self-hosting with `BILLING_ENABLED=false` are never artificially crippled.)*

---

## 6. Post-MVP & Multi-Year Horizon (Future Specs — Do Not Build Yet)

Each milestone below is a standalone future project to brainstorm and spec when customer demand triggers it:

### Post-MVP (Months 4–6 — Triggered by Serverless / SDK Demand)
- **Hosted HTTP / Streamable MCP Gateway (`POST /mcp/v1/{target_slug}`):** Mount Streamable HTTP MCP proxying on `cmd/monitoring` (or a dedicated `cmd/gateway` binary if edge scale demands it) backed by a `policy_db.mcp_targets` registry (upstream URL + encrypted auth header in `keystore_db`), allowing cloud-hosted agents (Claude API remote MCP, Vercel serverless, AWS Lambda) to connect with an `au_live_...` API key without a local sidecar.
- **Thin TypeScript & Python Custom Adapter SDK (`@agent-undo/sdk`, `agent-undo-sdk`):** ~100-line `defineAdapter({ name, snapshot, inverse, rollback })` helper packages wrapping the Stage 3 HTTP Webhook Adapter Protocol with typed payloads and HMAC verification.

### Year 1 — Production Reliability & Cross-System Sagas (\$0 → \$3M ARR)
- **Cross-System Distributed Saga Orchestrator:** Track causal dependencies across multi-tool runs (e.g., HubSpot + Stripe + Postgres in one run) and execute coordinated cross-system compensating rollbacks.
- **State Drift & Conflict Resolution:** Before executing rollback, re-fetch current live state and compare against `after_state_json`; surface Git-style field-level drift conflicts in the dashboard so rollbacks never silently overwrite concurrent human edits.
- **Enterprise Connector Expansion:** Salesforce, Shopify, NetSuite, Jira, Zendesk, AWS/Terraform, Snowflake.
- **CI/CD Agent Shadow Replay:** Replay recorded production runs against simulated shadow state in GitHub Actions before shipping prompt or model upgrades.

### Year 2 — Enterprise Security, Compliance & BYOC (\$3M → \$25M ARR)
- **BYOC / Self-Hosted Kubernetes Control Plane:** Helm charts, Terraform modules, air-gapped container images, and SSO/SAML + SCIM provisioning.
- **Tamper-Proof Hash-Chained Audit Trails:** Cryptographically chain action records, approvals, and rollbacks (`prev_hash` → SHA-256 chain) exportable for SOC 2, HIPAA, GDPR, and EU AI Act compliance.
- **Standalone `cmd/keystore` Extraction & Ephemeral Token Vault:** Split the already-isolated `KeystoreService` (`keystore_db`, `proto/keystore/v1`) into an independently deployed, mTLS-isolated `cmd/keystore` binary backed by AWS/GCP KMS or HashiCorp Vault, minting scoped, short-lived (~30s) tokens per approved call.
- **Automated Anomaly Circuit Breakers:** Mid-run behavioral anomaly detection (sudden 10x row spikes, tight retry loops, error-rate bursts) that automatically pauses or halts runaway agents.

### Years 3–5 — "Git for Live Business State" (\$25M → \$100M+ ARR)
- **Ephemeral State Branching ("Pull Requests for Operations"):** Virtualized isolated state branches where multiple agents execute in parallel, presenting a unified business-change diff for human or verifier-agent merge/discard.
- **Universal Agent Telemetry & Risk Scoring:** Cross-fleet reliability and risk-scoring dataset on model/prompt/tool failure modes.
- **Embedded Agentic Operational Liability:** Deterministic blast-radius enforcement + cryptographic audit trails enabling commercial insurer partnerships for AI operational liability coverage.

---

## 7. What's Left to the Builder

- Exact timing of when to promote Post-MVP items (Hosted HTTP MCP Gateway, TS/Python SDK) into active specs based on early user feedback.
- All implementation details for Stages 1–4 are owned by their respective linked technical specs and plans.
