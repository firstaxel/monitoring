# Design: Open-Core & SaaS Platform Services Roadmap (`monitoring` / `agent-undo`)

**Date:** 2026-12-31  
**Status:** Approved (Reconciled with `FUTURE.txt` SaaS MVP deltas)  
**Builds On:** [2026-12-31-agent-undo-design.md](2026-12-31-agent-undo-design.md) (implemented on `main` @ `4bad3f4`)  
**Master Roadmap:** [2026-12-31-saas-roadmap-design.md](2026-12-31-saas-roadmap-design.md)

---

## 1. Intent & Why

The core deterministic rollback & MCP proxy foundation is complete and live-verified: `bin/monitoring` (Connect-Go control-plane API server), `bin/agent-undo` (standalone CLI + stdio MCP proxy), fail-closed policy engine, four adapters (`rest`, `filesystem`, `postgres`, `generic`), cross-process `WatchRun` via PostgreSQL `LISTEN`/`NOTIFY`, and database-per-service isolation (`policy_db`, `journal_db`).

The goal of this next phase is to evolve the repository into an **Open-Core product released in clean waves**:

1. **Wave 1 — Open-Source Zero-Server & Self-Host Foundation:** Remove all adoption friction for solo developers and self-hosting teams. A developer should be able to run `agent-undo proxy` locally in 30 seconds with **zero Postgres and zero server** (embedded SQLite + `agent-undo init`), OR self-host the existing Postgres stack with a single `kiri compose up` / `docker compose up` via embedded auto-migrations.
2. **Wave 2 — Auth, Low-Latency Remote Ingest (`--server`), Hosted SaaS, Blast-Radius Rules & Slack Approvals:** Start with self-contained **`AuthService`** (`auth_db`, users/orgs/RBAC, `au_...` API keys) + low-latency **`IngestService`** (`agent-undo --server` with local policy version caching and async `READ_ONLY` recording so developer laptops and sidecars keep near-zero latency without holding raw Postgres credentials), then layer **Blast-Radius Policy Rules** (max writes/run, row/batch/dollar caps), **Human-in-the-Loop Slack & Dashboard Approvals** (`approval_db` + `POST /webhooks/slack/interactions` + NATS/in-process wakeups — the #1 paid conversion trigger), **NATS JetStream** durable background jobs/events (`cmd/worker`), **Notifications & Email**, optional **Stripe Billing** (Free / Pro \$79 / Team \$249 + 3/30/90-day retention, disabled cleanly in OSS self-hosted mode via `BILLING_ENABLED=false`), **Redis** caching/rate-limiting, and **OpenTelemetry Observability**.
3. **Wave 3 — Scale Storage & Enterprise Compliance:** Add **S3/R2 Snapshot Offload** (`pkg/storage`) and **Compliance Audit Exports** (`pkg/export`, CSV/JSON/SIEM). *(Native SaaS Connectors + HTTP Webhook Custom Adapter Protocol are specified separately in [2026-12-31-connectors-and-webhook-adapter-design.md](2026-12-31-connectors-and-webhook-adapter-design.md) and execute right after Wave 2.)*

All three waves are covered in the phased implementation plan so each wave can be executed sequentially when ready.

---

## 2. Open-Core Boundary (Free OSS vs Paid SaaS)

Easy zero-friction local adoption drives bottom-up developer trust and team upgrades, provided the boundary between individual productivity (free OSS) and team governance / zero-ops scale (paid SaaS) stays clear:

| Capability | Open Source (Local & Basic Self-Host) | Hosted SaaS (Pro / Team / Enterprise) |
|---|---|---|
| **CLI & MCP Proxy** | Full `agent-undo` binary, embedded SQLite default, `policy.json`, `--dry-run`, rollback, `agent-undo init` | Same CLI pointed at `--server https://api...` with scoped `au_...` API key |
| **Core Adapters** | All adapters ship in open-source `pkg/adapter` (unlimited locally & with `BILLING_ENABLED=false`) | Cloud plan gating (`BILLING_ENABLED=true`): Free = `postgres`/`filesystem`/`rest`/`generic`; Pro (\$79) = + `stripe`/`hubspot`/`linear`/`github`/`slack`; Team (\$249) = + Custom Webhook Adapters |
| **Auth & Orgs** | Own Go `AuthService` (email/password, scoped `au_...` API keys, basic single-org / optional `--auth-mode=disabled` for trusted local LAN) | Multi-org workspaces (Free 1 seat, Pro 5 seats, Team 20 seats), RBAC (`OWNER`/`ADMIN`/`DEVELOPER`/`AUDITOR`), GitHub/Google OAuth, SSO/SAML |
| **Notifications & Email** | Local SMTP (`axllent/mailpit`) & generic signed webhook | Managed Email (Resend/SES/Postmark), Slack/Discord/PagerDuty rules & digests |
| **Background Jobs** | Optional in-process bus (minimal solo self-host) or NATS JetStream (`cmd/worker`) | Managed NATS JetStream worker fleet with DLQ replay & high concurrency |
| **Retention & Storage** | Configurable retention (`DEFAULT_RETENTION_DAYS`, `0` = unlimited) in Postgres/SQLite | Cloud retention tiers (Free 3 days, Pro 30 days, Team 90 days), S3/R2 large-snapshot offload, SIEM/CSV export |
| **Billing & Quotas** | Disabled cleanly (`BILLING_ENABLED=false` → `NoopQuotaEnforcer`) | Stripe subscriptions (Free 1k / Pro \$79 25k / Team \$249 150k actions/mo), metered quotas, self-serve billing portal |
| **High-Value Team Hook** | Fail-closed `BLOCKED` on `REQUIRE_APPROVAL` in headless local SQLite mode | **Wave 2 MVP:** Slack 1-Click & Dashboard Approvals (Pro) + Multi-Approver / Channel-Routed Rules (Team) + Blast-Radius UI Rules |

---

## 3. Goals, Non-Goals, and Anti-Goals

### Goals
- Keep **zero breaking changes** to existing `policy.v1.PolicyService` and `journal.v1.RunService` Protobuf contracts.
- Enable **zero-server local mode** in `cmd/agent-undo` via embedded pure-Go SQLite (`modernc.org/sqlite`) when no `--server` or Postgres URL is configured.
- Enable **one-command self-hosting** via `//go:embed` SQL migrations and `IngestService` Connect-Go RPCs so developer laptops use `au_...` API keys instead of Postgres credentials.
- Build a **self-contained Go `AuthService`** (`auth_db`) with no mandatory third-party identity vendor so self-hosters and SaaS share one clean authentication & API-key path.
- Build a **pluggable `BillingService`** (`billing_db`, Stripe) cleanly gated behind `BILLING_ENABLED` so OSS self-hosters run with zero Stripe keys or billing tables required.
- Introduce **`cmd/worker` + NATS JetStream** (`nats:2.11-alpine`) for durable async email delivery, webhook/chat alerting, Stripe usage metering, and scheduled snapshot retention cleanup.
- Reuse the exact container images already installed locally in `kiri`: `postgres:19-alpine`, `nats:2.11-alpine`, `redis:8-alpine`, `axllent/mailpit:latest`, `jaegertracing/jaeger:2.22.0`, `prom/prometheus:latest`, `grafana/grafana:latest`.

### Non-Goals (Deferred Beyond This Roadmap)
- Frontend TypeScript/React dashboard UI implementation (built separately against the Buf-generated Connect-Web clients).
- Enterprise SAML/SCIM IdP connectors and custom Terraform/Helm charts (follow-up after Wave 2 SaaS launch).
- Multi-region active-active database replication.

### Anti-Goals (Failure Modes to Avoid)
- **Forcing external cloud dependencies on self-hosters:** Self-hosted deployments must never require Stripe, Clerk, Resend, or telemetry callbacks to boot or operate.
- **Exposing PostgreSQL credentials to developer laptops:** Remote `agent-undo` clients must authenticate exclusively with revocable, scoped `au_...` API keys over Connect-Go HTTPS.
- **Blocking MCP tool execution on slow email/Slack/Stripe calls:** All notifications, emails, and Stripe usage reports MUST be asynchronous via `pkg/events` (NATS JetStream) so proxy latency stays minimal.
- **Storing plaintext API keys or Stripe webhook drift:** API keys are stored only as SHA-256 hashes (shown once at creation); Stripe webhooks must be signature-verified and idempotent by `stripe_event_id`.
- **Cross-database SQL joins:** Each new domain (`auth_db`, `keystore_db`, `billing_db`, `notification_db`, `approval_db`) owns its own PostgreSQL database, migrations, and `sqlc` package, communicating across domains only via Go interfaces / Connect-Go RPCs / JetStream events.

---

## 4. Constraints

- **Toolchain & Style:** Go `1.27.2`, `AGENTS.md` conventions (`slog` typed attributes + `*Context` + `snake_case` + lowercase messages, `errorlint`, `revive`, `gocritic`, `make format`, `make lint`, `make build`).
- **Database & Codegen:** `pgx/v5` + `sqlc` + `goose` (with `//go:embed` migration runners for Postgres and SQLite), `aarondl/null/v9`, Buf (`buf lint` + `buf generate`). Never hand-edit `gen/` or `pkg/db/*/sqlc/`.
- **Local Container Runtime:** `DOCKER ?= kiri` in `Makefile`; Postgres stays on `127.0.0.1:5433:5432` (volume `monitoring-postgres-data`) so it never conflicts with host Podman Postgres on `5432`. Compose uses optional profiles (`platform`, `observability`) so `make db` stays lightweight.
- **Stdio Safety:** `cmd/agent-undo` must preserve `os.Stderr`-only logging from line 1 of `main()` across all storage/transport modes (SQLite, Connect-Go `--server`, direct Postgres).

---

## 5. Approaches Considered

| Approach | Summary | Trade-offs |
|---|---|---|
| **1. Modular Services + Dedicated `cmd/worker` + NATS JetStream *(Selected)*** | One Go repo, strict DB-per-service (`policy_db`, `journal_db`, `auth_db`, `keystore_db`, `billing_db`, `notification_db`, `approval_db`), Connect-Go protos, and 3 binaries (`cmd/agent-undo`, `cmd/monitoring`, `cmd/worker`). NATS JetStream (`nats:2.11-alpine`) powers async events/jobs behind a `pkg/events.Bus` interface (with in-process fallback for minimal solo self-host). | Minimal RAM/ops footprint; matches existing `kiri` images; zero JVM/Kafka overhead; clean OSS (`BILLING_ENABLED=false`) vs SaaS boundary; any domain (including `KeystoreService` → `cmd/keystore`) can split into its own deployable binary later with zero proto/client changes. |
| **2. Separate Microservice Binaries + Apache Kafka from Day 1** | 6+ standalone binaries (`cmd/auth-svc`, `cmd/billing-svc`, `cmd/notify-svc`, etc.) talking over Connect-Go RPC + Kafka (`KRaft`). | Independent scaling from day 1, but heavy operational & memory cost that harms self-hostability and slows iteration before scale demands it. |
| **3. PostgreSQL-Only Job Queue (No NATS / No Redis)** | Run emails, webhooks, metering, and retention via Postgres `SKIP LOCKED` job tables inside `cmd/monitoring`. | Fewer containers, but couples high-volume event fan-out and real-time alerting to Postgres I/O and loses JetStream consumer groups, stream replay, and decoupled worker scaling. |

---

## 6. System Design

### 6.1 Strict 1-Binary-Per-DB & Gateway Architecture

```text
cmd/
  agent-undo/             # OSS CLI & Stdio MCP proxy (SQLite local | --server / agent-undo login | direct Postgres; + init)
  gateway/                # Lightweight frontend-secure Go API gateway (ONLY public port; CORS, security headers, HttpOnly refresh cookie, IP/org rate limits, auth+RBAC, HMAC internal principal signing, streaming-safe proxy)
  auth/                   # AuthService binary (owns auth_db exclusively; + internal AuthenticateBearer & CLI device-code auth)
  policy/                 # PolicyService binary (owns policy_db exclusively)
  journal/                # RunService + IngestService binary (owns journal_db exclusively; calls cmd/policy & optional cmd/billing over internal Connect-Go RPCs)
  notification/           # NotificationService binary (owns notification_db exclusively)
  billing/                # Optional BillingService + POST /webhooks/stripe binary (owns billing_db exclusively; omitted in OSS mode)
  worker/                 # NATS JetStream background worker (email, webhooks/Slack, Stripe metering, retention cron)

scripts/
  install-cli.sh          # One-command CLI installer (curl -fsSL <url>/install-cli.sh | sh) with SHA-256 checksum verification
  install-server.sh       # One-command self-host stack deployer (curl -fsSL <url>/install-server.sh | sh) generating secrets & booting the split stack

proto/
  policy/v1/              # Existing PolicyService (unchanged)
  journal/v1/             # Existing RunService (unchanged)
  ingest/v1/              # NEW (Wave 2): IngestService (remote agent-undo proxy -> gateway -> cmd/journal)
  auth/v1/                # NEW (Wave 2): AuthService (signup, login, OAuth, device-code CLI login, orgs, members, RBAC, API keys, internal token verification)
  notification/v1/        # NEW (Wave 2): NotificationService (channels, alert rules, delivery history, test send; future Slack OAuth v2 workspace installs)
  billing/v1/             # NEW (Wave 2): BillingService (plans, subscription, usage summary, Stripe checkout/portal, internal quota check)
  keystore/v1/            # PLANNED (Wave 3): KeystoreService (envelope-encrypted per-org secrets & access audit log; future cmd/keystore boundary)
  approval/v1/            # PLANNED (Wave 3): ApprovalService (human-in-the-loop pause/approve/deny + Slack interactive webhook)

pkg/
  db/
    migrate/              # Embedded //go:embed migration runner for all DBs
    sqlite/               # Wave 1: Pure-Go SQLite implementation of PolicyRepository + JournalRepository
    policy/               # Existing policy_db (+ encrypted connector_secrets; future environment scoping)
    journal/              # Existing journal_db (+ rollback_leases, snapshots_pruned_at; future environment & approval refs)
    auth/                 # Wave 2: auth_db (users, orgs, memberships, sessions, api_keys, oauth_accounts, device_auth_codes)
    notification/         # Wave 2: notification_db (channels, alert_rules, deliveries; future slack_installations)
    billing/              # Wave 2: billing_db (plans, subscriptions, usage_buckets, stripe_events)
    keystore/             # Planned (Wave 3): keystore_db (secrets with envelope DEK/KEK encryption, secret_access_logs)
    approval/             # Planned (Wave 3): approval_db (approval_requests, approval_votes)
  gateway/                # Wave 2: Lightweight reverse proxy, security headers, strict CORS, HttpOnly refresh cookie + Origin/CSRF, streaming proxy, signed internal principal forwarding
  events/                 # EventBus interface + NATS JetStream impl + in-process fallback impl
  email/                  # EmailSender interface + SMTP (Mailpit/generic) + Resend/SES provider
  notify/                 # Slack, Discord, PagerDuty, HMAC-SHA256 generic webhook dispatchers
  billing/                # QuotaEnforcer interface + Stripe client + NoopQuotaEnforcer (OSS mode)
  ratelimit/              # Limiter interface + Redis sliding-window limiter + in-memory fallback
  telemetry/              # OpenTelemetry tracing (OTLP/Jaeger) + Prometheus /metrics endpoint
  middleware/
    auth.go               # Connect-Go interceptor: validates JWT or Bearer au_... API key, injects AuthContext, RBAC table
    internal_auth.go      # Zero-trust HMAC-SHA256 signed X-Internal-Principal + timestamp verification for private backend binaries
    ratelimit.go          # Per-tenant / per-API-key / per-IP rate limiter
```

#### Zero-Trust Gateway & Frontend Security Contract
- **Network isolation:** Only `cmd/gateway` publishes a host port (`:8080`). All domain binaries (`cmd/auth`, `cmd/policy`, `cmd/journal`, `cmd/notification`, `cmd/billing`) listen strictly on the private container network and reject any request missing a valid `INTERNAL_AUTH_SECRET` HMAC-SHA256 signature within ±30s timestamp skew (`middleware.InternalAuthInterceptor`). `cmd/gateway` strips all client-supplied `X-Internal-*` headers before routing.
- **Browser & Connect-Web security:**
  - Strict `CORS_ALLOWED_ORIGINS` allowlist (never `*` with credentials), exposing `Connect-*`, `X-Request-ID`, `Retry-After`, and `X-Org-ID`.
  - Security headers on every response: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy: camera=(), microphone=(), geolocation=()`, `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`, and `Strict-Transport-Security` over HTTPS / `X-Forwarded-Proto: https`.
  - **Dual refresh-token transport:** For browser clients (`X-Auth-Cookie-Mode: 1` or allowed `Origin` + cookie mode), `cmd/gateway` intercepts `Register`/`Login`/`OAuthCallback`/`RefreshToken` responses to set `Set-Cookie: au_refresh=<token>; HttpOnly; Secure; SameSite=Lax; Path=/auth.v1.AuthService/; Max-Age=2592000` and strip `refresh_token` from the JSON response body; on `RefreshToken`/`Logout`, `cmd/gateway` validates `Origin` against `CORS_ALLOWED_ORIGINS` before injecting the cookie token (and clears it on `Logout`). CLI/native clients omit cookie mode and use JSON tokens or `au_live_...` API keys.
  - Stricter per-IP brute-force rate limiting on public auth RPCs (`Login`, `Register`, `RefreshToken`, `OAuthCallback`, `StartDeviceAuth`) using `TRUSTED_PROXIES`-aware client IP extraction, plus per-org/per-key rate limits on authenticated RPCs.
  - Streaming-safe reverse proxy (`FlushInterval: -1`, `http.NewResponseController` clearing `WriteTimeout`) for Connect-Web `RunService.WatchRun` and future `ApprovalService.RequestAndWatchApproval`.
  - Raw-body passthrough for `POST /webhooks/stripe` -> `cmd/billing` (only when `BILLING_SERVICE_URL` is configured).

#### Developer CLI Cloud/Self-Host Login (`agent-undo login`)
- Adds RFC 8628-inspired device-code RPCs to `AuthService` (`StartDeviceAuth`, `ApproveDeviceAuth`, `PollDeviceAuth`) backed by `device_auth_codes` in `auth_db`.
- `agent-undo login [--server <url>] [--api-key <key>]` runs browser/device approval against the web frontend (or validates & saves a provided API key), mints a revocable machine-scoped `au_live_...` API key (`proxy:write`, `runs:read`, `runs:rollback`), and persists `{server_url, org_id, api_key}` to `~/.config/agent-undo/config.json` (`0600`).
- `agent-undo logout` revokes/removes local credentials; `agent-undo whoami` displays current server/org mode.
- CLI storage resolution priority: `--local` (force SQLite) → CLI flags (`--server`/`--api-key`) → env vars (`AGENT_UNDO_SERVER_URL`/`AGENT_UNDO_API_KEY`) → `~/.config/agent-undo/config.json` → direct Postgres env → local SQLite default.

---

### 6.2 Wave 1 — Open-Source Zero-Server Local Mode & Embedded Auto-Migrations

*(Sequencing decision: Wave 1 ships strictly zero-server SQLite + `agent-undo init` + embedded auto-migrations + OSS release hygiene. Remote `--server` mode and `IngestService` start Wave 2 right alongside `AuthService` and `au_...` API keys so zero throwaway authentication code is written.)*

#### 6.2.1 Local SQLite & Direct Postgres Modes in `cmd/agent-undo` (Wave 1)
1. **Direct Postgres mode** (when `JOURNAL_DATABASE_URL` / `DATABASE_URL` is set): Preserves current direct-DB behavior 100% unchanged.
2. **Zero-Server Local SQLite mode (new default when no Postgres URL or `--server` is set):**
   - Stores both policies and journal in a single local SQLite database at `~/.local/share/agent-undo/undo.db` (overridable via `--db <path>` or `AGENT_UNDO_DB_PATH`) using pure-Go `modernc.org/sqlite` (zero CGO, cross-compiles cleanly to Linux/macOS/Windows).
   - Implements `service.PolicyRepository` and `service.JournalRepository` with WAL mode (`PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;`) and an in-process + SQLite file lock for `TryAdvisoryLock`.
   - Zero Postgres, zero Docker/kiri, zero network calls required.

#### 6.2.2 `agent-undo init` Command & OSS Hygiene
- Creates `./policy.json` (if absent) with safe fail-closed defaults scoped to the current working directory (`allowed_roots: ["."]`).
- Detects and prints ready-to-paste JSON snippets for Claude Code, Claude Desktop, and Cursor MCP configs.
- Adds `LICENSE`, `README.md` (60-second quickstart + MCP config snippets), and `.goreleaser.yaml` for cross-platform `agent-undo` binary releases.

#### 6.2.3 Embedded Auto-Migrations (`pkg/db/migrate`)
- Embeds all `pkg/db/<domain>/migrations/*.sql` via `//go:embed` using `goose.SetBaseFS(...)`.
- `cmd/monitoring` accepts `AUTO_MIGRATE=true` (enabled by default in `compose.yaml`, default `false` in production unless explicitly enabled) to apply migrations on startup for each enabled database.
- `scripts/init-dbs.sql` initializes `policy_db`, `journal_db`, `auth_db`, `keystore_db`, `notification_db`, `billing_db`, and `approval_db` on fresh Postgres startup.

---

### 6.3 Wave 2 — Auth, Remote Ingest (`--server`), & SaaS Platform Services

#### 6.3.1 Auth Service (`auth_db`, `proto/auth/v1/auth.proto`)
Owns `auth_db` exclusively:
- **Tables:**
  - `users` (`id UUID PK`, `email TEXT UNIQUE NOT NULL`, `password_hash TEXT` nullable for OAuth-only, `name TEXT`, `email_verified_at TIMESTAMPTZ`, `created_at`)
  - `organizations` (`id UUID PK` — maps 1:1 to `tenant_id` across all other DBs!, `name TEXT`, `slug TEXT UNIQUE`, `created_at`)
  - `memberships` (`org_id UUID`, `user_id UUID`, `role TEXT` — `OWNER`, `ADMIN`, `DEVELOPER`, `AUDITOR`, `created_at`, `PRIMARY KEY (org_id, user_id)`)
  - `invitations` (`id UUID PK`, `org_id UUID`, `email TEXT`, `role TEXT`, `token_hash TEXT UNIQUE`, `expires_at`, `accepted_at`)
  - `sessions` (`id UUID PK`, `user_id UUID`, `refresh_token_hash TEXT UNIQUE`, `expires_at`, `revoked_at`, `user_agent`, `ip_address`)
  - `oauth_accounts` (`provider TEXT`, `provider_user_id TEXT`, `user_id UUID`, `PRIMARY KEY (provider, provider_user_id)`)
  - `api_keys` (`id UUID PK`, `org_id UUID`, `created_by UUID`, `name TEXT`, `environment TEXT NOT NULL DEFAULT 'default'` — scopes key to `'default'`, `'staging'`, or `'production'`, `key_prefix TEXT` e.g. `au_live_a1b2c3d4`, `key_hash TEXT UNIQUE` SHA-256, `scopes TEXT[]` e.g. `["proxy:write","runs:read","runs:rollback","policy:write"]`, `last_used_at`, `expires_at`, `revoked_at`, `created_at`)
- **Security & Multi-Org Contracts *(includes builder-check calls)*:**
  - Passwords hashed with **Argon2id** (`golang.org/x/crypto/argon2`).
  - **User-scoped JWTs + explicit org resolution *(builder-check call)*:** Access JWTs (15m TTL, Ed25519/HS256) identify `user_id` + `session_id`; active org is passed via `X-Org-ID` header (or `req.tenant_id`) and validated against `memberships` (read-through cached in Redis for 30s and invalidated via NATS on membership/role changes) so role revocations take effect immediately without waiting for JWT expiry.
  - **OAuth flow *(builder-check call)*:** The external frontend handles the browser redirect and passes `(provider, code, state, redirect_uri)` to `AuthService.OAuthCallback` Connect-Go RPC, which exchanges the code server-side and returns access + refresh tokens. Auto-linking to an existing password account happens **only** when both the OAuth provider's email (`email_verified == true`) and the existing account's email are verified.
  - **Self-host signup gating *(builder-check call)*:** Controlled by `ALLOW_SIGNUP=true|false` (default `true` for SaaS; self-hosters can set `ALLOW_SIGNUP=false` plus `BOOTSTRAP_ADMIN_EMAIL`/`BOOTSTRAP_ADMIN_PASSWORD` to seed the first owner). Issuing `au_...` API keys requires a verified email when `AUTH_MODE=enforced`.
  - CLI/Proxy auth uses `Authorization: Bearer au_live_<32-byte-random-base62>` — plaintext returned **once** on creation, stored only as SHA-256 hash, optionally cached in Redis (`api_key:<sha256>`, TTL 60s, invalidated on revoke).
  - **Self-host escape hatch:** `AUTH_MODE=enforced` (default for SaaS & team self-host) vs `AUTH_MODE=disabled` (trusted single-user localhost mode falling back to `DEFAULT_TENANT_ID`, preserving backwards compatibility with existing tests/dev setups).
- **Connect-Go Interceptor (`pkg/middleware/auth.go`):**
  - Verifies JWT or `au_...` API key on all RPCs except public auth endpoints (`Register`, `Login`, `RefreshToken`, `OAuthCallback`, `/livez`, `/readyz`, Stripe webhook).
  - Injects `AuthPrincipal{UserID, OrgID, Role, Scopes, AuthMethod}` into `context.Context`, overriding/validating `tenant_id` and enforcing RBAC per RPC (`AUDITOR` read-only, `DEVELOPER` proxy/inspect/rollback, `ADMIN`/`OWNER` policy/members/billing).

#### 6.3.2 Remote Proxy Mode (`--server`) & `proto/ingest/v1/ingest.proto` (`IngestService`)
Enabled once `AuthService` + `au_...` API keys exist:
- **Mode priority in `cmd/agent-undo`:** `--server <url>` (`AGENT_UNDO_SERVER_URL`) + `--api-key` (`AGENT_UNDO_API_KEY`) takes top priority, then direct Postgres, then local SQLite default. Passing both `--server` and `--policy` is rejected as an ambiguous startup error *(builder-check call)*.
- **Low-Latency `--server` Optimizations *(user priority — zero unnecessary hot-path lag)*:**
  - **Local Policy Version Cache:** `mcp.RemoteInterceptor` caches the active `policy.Config` in memory with a short TTL (default 15s) using `GetEffectivePolicy(if_none_match_version)` plus response-header `X-AgentUndo-Policy-Version` invalidation hints from `RecordAction`/`StartRun`, making per-call policy evaluation `<1ms` without a server round-trip per tool call.
  - **Async Buffered `READ_ONLY` Ingest:** `READ_ONLY` tool calls return immediately to the MCP client and enqueue `RecordAction` onto a bounded background buffer (flushed synchronously before `CompleteRun`), giving `~0ms` added network latency on reads. Mutating (`REVERSIBLE`, `BLOCKED`, `REQUIRE_APPROVAL`) calls remain strictly synchronous and fail-closed so no write audit log is ever lost.
- **Server downtime behavior *(builder-check call)*:** In `--server` mode, if `cmd/monitoring` is unreachable during a mutating `tools/call`, `agent-undo` **fails closed (`BLOCKED`)** rather than allowing unlogged mutations.
- **RPCs (`IngestService`):**
  - `GetEffectivePolicy(GetEffectivePolicyRequest) returns (GetEffectivePolicyResponse)` — returns active tenant `policy.Config` JSON + version (supports `if_none_match_version` caching).
  - `StartRun(StartRunRequest) returns (StartRunResponse)` — checks `QuotaEnforcer` before creating run.
  - `RecordAction(RecordActionRequest) returns (RecordActionResponse)` — atomically assigns `seq_num`, persists action to `journal_db`, publishes live `WatchRun` event, and emits JetStream event for metering/notifications. Never rejects due to quota after a mutation already executed.
  - `CompleteRun(CompleteRunRequest) returns (CompleteRunResponse)`
  - **Local rollback write-back *(updated builder-check call — multi-replica DB lease)*:** `BeginRollback`, `ReportRollbackStep`, and `FinishRollback` coordinate via a **DB-backed rollback lease** (`rollback_lease_token UUID` + `rollback_lease_expires_at TIMESTAMPTZ` on `journal_db.runs`, default 2-minute TTL refreshed on each `ReportRollbackStep`, checked atomically inside `InTx` by both `RunService.RollbackRun` and `IngestService.BeginRollback`). This avoids pinning session-level `pgxpool.Conn` advisory locks across multi-replica unary RPCs or leaking locks if a client crashes mid-rollback. Meanwhile, `agent-undo runs` and `agent-undo inspect` in `--server` mode call `RunService` directly with the `au_...` API key.
- **Hybrid Local + Cloud Credential & Multi-Tenant Server Adapter Security *(user decision 1A + builder-check call)*:**
  - In `--server` mode, local `agent-undo` uses local environment variables (`STRIPE_API_KEY`, `HUBSPOT_ACCESS_TOKEN`, `TARGET_DATABASE_URL`, etc.) for zero-latency pre-state snapshots and risk checks.
  - For **1-Click Cloud Web Rollback** (`RunService.RollbackRun` / `RollbackToSeq` / `BulkRollbackRuns`) in multi-tenant mode (`AUTH_MODE=enforced` and `ALLOW_SERVER_LOCAL_ADAPTERS=false`), `cmd/monitoring` disables host `filesystem` writes and never reads `os.Getenv` for customer credentials. Instead, it resolves per-org credentials exclusively from **`KeystoreService` (`keystore_db`)** and routes all outbound HTTP/DB rollback connections through `netutil.NewSSRFProtectedHTTPClient` / SSRF-checked dialer.
  - Client-local targets (`filesystem`, and `postgres` runs without a cloud Postgres DSN stored in `KeystoreService`) return rollback step status `SKIPPED_CLIENT_ONLY` on cloud rollback so local targets undo safely via `agent-undo rollback --server`.
  - When `BILLING_ENABLED=true`, connector plan entitlements (`QuotaEnforcer.AllowConnector`) are enforced on `PolicyService.UpdatePolicy` (rejecting unauthorized connector activation) and on `IngestService.GetEffectivePolicy` (disabling connectors if a plan downgrades).

#### 6.3.2b Dedicated Keystore Service (`keystore_db`, `proto/keystore/v1/keystore.proto`, `pkg/keystore`) *(Zero-Hop In-Process Today, Future `cmd/keystore` Boundary)*
Isolates all customer credentials (connector API keys, cloud Postgres/Supabase DSNs, webhook HMAC secrets, Slack OAuth bot tokens, notification channel secrets) out of `policy_db` and `notification_db` into a dedicated `keystore_db` with zero extra network latency in Stage 2:
- **Tables (`keystore_db`):**
  - `secrets` (`id UUID PK`, `org_id UUID NOT NULL`, `name TEXT NOT NULL`, `environment TEXT NOT NULL DEFAULT 'default'`, `kind TEXT NOT NULL` — `CONNECTOR`, `WEBHOOK`, `SLACK_BOT`, `NOTIFICATION`, `key_version INTEGER NOT NULL DEFAULT 1`, `wrapped_dek BYTEA NOT NULL`, `ciphertext BYTEA NOT NULL`, `nonce BYTEA NOT NULL`, `created_by UUID`, `updated_at TIMESTAMPTZ`, `revoked_at TIMESTAMPTZ`, `UNIQUE (org_id, environment, name)`)
  - `secret_access_logs` (`id UUID PK`, `org_id UUID NOT NULL`, `secret_id UUID NOT NULL`, `actor_type TEXT NOT NULL` — `USER`/`SERVICE`/`WORKER`, `actor_id TEXT NOT NULL`, `action TEXT NOT NULL` — `CREATE`/`ROTATE`/`DECRYPT`/`DELETE`, `purpose TEXT NOT NULL`, `created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`)
- **Envelope Encryption (`pkg/keystore`):**
  - Every secret is encrypted with its own random 256-bit Data Encryption Key (DEK, AES-256-GCM with `org_id:environment:name` as AAD); the DEK is wrapped by a pluggable `MasterKeyProvider` (Stage 2: `KEYSTORE_MASTER_KEY` env-backed KEK supporting rotation via `key_version`; Year 2: AWS/GCP KMS or HashiCorp Vault).
  - Plaintext secret values are **never** returned by `ListSecrets` (returns metadata only: `name`, `kind`, `environment`, `key_version`, `updated_at`), and every server-side `Resolve` call writes an entry to `secret_access_logs`.
- **RPCs (`keystore.v1.KeystoreService`, `ADMIN`/`OWNER` only):** `PutSecret`, `RotateSecret`, `ListSecrets`, `DeleteSecret`, `ListSecretAccessLogs`.
- **Deployment Boundary:** Wired directly in-process inside `cmd/monitoring` and `cmd/worker` via a Go `SecretResolver` interface today (zero RPC hop latency), and cleanly extractable into a standalone mTLS-isolated `cmd/keystore` binary in Year 2 with zero schema or caller changes.

#### 6.3.3 Event Bus & Background Worker (`pkg/events`, `cmd/worker`, NATS JetStream)
- **Why NATS JetStream (`nats:2.11-alpine`):** Single ~15 MB container (already in your `kiri`), persistent durable streams with ACK/NAK retries, consumer groups, backoff redelivery, and Dead-Letter Queue (DLQ) — zero JVM/ZooKeeper/Kafka overhead.
- **Streams & Subjects:**
  - Stream `AGENT_EVENTS` (`agent.events.>`):
    - `agent.events.action.recorded` — emitted by `JournalService` on every action (`BLOCKED`, `EXECUTED`, `DRY_RUN`, `FAILED`)
    - `agent.events.rollback.completed` / `agent.events.rollback.failed`
    - `agent.events.policy.updated`
    - `agent.events.run.started` / `agent.events.run.completed`
  - Stream `JOBS_EMAIL` (`jobs.email.send`) — transactional email delivery (verification, org invite, password reset, critical alert email, billing warning)
  - Stream `JOBS_WEBHOOK` (`jobs.webhook.deliver`) — Slack, Discord, PagerDuty, and HMAC-SHA256 generic webhook deliveries with exponential backoff
  - Stream `JOBS_METERING` (`jobs.metering.record`) — per-org action & storage byte counters synced to `billing_db` and Stripe
  - Stream `DLQ` (`dlq.>`) — permanently failed messages after max deliveries (e.g., 5 attempts) for operator inspection/replay
- **Fallback for Minimal Self-Hosting:** When `NATS_URL` is empty, `pkg/events` falls back to a bounded in-process channel bus (`events.NewMemoryBus`) running inside `cmd/monitoring` so small self-hosters don't even need NATS to get basic email/webhook alerts.
- **Scheduled Jobs inside `cmd/worker`:**
  - Coordinated across worker replicas using `TryAdvisoryLock` (existing pattern!).
  - **Retention Pruner *(builder-check call)* (hourly):** Strips heavy snapshot blobs (`before_state_json`, `after_state_json`, `inverse_plan_json`, plus Wave 3 S3 objects) and stamps `snapshots_pruned_at` on `actions` older than each org's `retention_days`, while keeping lightweight `runs`/`actions` audit metadata intact for dashboard stats and compliance history. When `BILLING_ENABLED=false`, controlled by `DEFAULT_RETENTION_DAYS` (`0` = retain forever by default).
  - **Stripe Usage Reporter** (every 15m): flushes un-synced hourly `usage_buckets` to Stripe Meter Events API with deterministic idempotency keys (`<org_id>:<hour_bucket>:<metric>`).
  - **Session & Token Cleaner** (daily): purges expired sessions and invitations from `auth_db`.

#### 6.3.4 Notification & Email Service (`notification_db`, `proto/notification/v1/notification.proto`)
Owns `notification_db` exclusively:
- **Tables:**
  - `notification_channels` (`id UUID PK`, `org_id UUID`, `kind TEXT` — `EMAIL`, `SLACK`, `DISCORD`, `WEBHOOK`, `PAGERDUTY`, `name TEXT`, `secret_ref TEXT` referencing `keystore_db` for webhook URL / signing secret / credentials, `config_json JSONB` for non-secret settings like channel ID or recipients, `enabled BOOLEAN`, `created_at`)
  - `slack_installations` *(user decision 2A — multi-tenant "Add to Slack" OAuth v2)* (`org_id UUID PK`, `team_id TEXT UNIQUE NOT NULL`, `team_name TEXT`, `bot_user_id TEXT`, `bot_token_secret_ref TEXT NOT NULL` stored in `keystore_db`, `default_approval_channel_id TEXT`, `installed_by UUID`, `installed_at TIMESTAMPTZ`)
  - `slack_user_links` *(optional Team RBAC mapping)* (`org_id UUID`, `slack_user_id TEXT`, `user_id UUID`, `PRIMARY KEY (org_id, slack_user_id)`)
  - `alert_rules` (`id UUID PK`, `org_id UUID`, `channel_id UUID REFERENCES notification_channels(id) ON DELETE CASCADE`, `event_type TEXT` — `ACTION_BLOCKED`, `ROLLBACK_FAILED`, `ROLLBACK_COMPLETED`, `POLICY_UPDATED`, `QUOTA_WARNING`, `tool_pattern TEXT`, `enabled BOOLEAN`)
  - `notification_deliveries` (`id UUID PK`, `org_id UUID`, `channel_id UUID`, `event_id UUID`, `status TEXT` — `PENDING`, `DELIVERED`, `FAILED`, `attempts INTEGER`, `last_error TEXT`, `created_at`, `delivered_at`)
- **Multi-Tenant Slack OAuth v2 Endpoints (`cmd/monitoring`):**
  - `GET /oauth/slack/install` (authenticated via short-lived signed state token from `NotificationService.BeginSlackInstall`) redirects org admin to Slack OAuth v2 (`chat:write`, `channels:read`, `groups:read`, `im:write`).
  - `GET /oauth/slack/callback` exchanges `code` server-side using `SLACK_CLIENT_ID`/`SLACK_CLIENT_SECRET`, stores the `xoxb-...` bot token in `KeystoreService`, and upserts `slack_installations`. Single-tenant self-hosters can skip OAuth and set `SLACK_BOT_TOKEN` + `SLACK_APPROVAL_CHANNEL` directly.
- **Email Providers (`pkg/email`):**
  - `EMAIL_PROVIDER=smtp` (default — works directly with local **`axllent/mailpit`** on `localhost:1025` / web UI `http://localhost:8025` or any self-hosted SMTP server!)
  - `EMAIL_PROVIDER=resend` (or `postmark`/`ses` via standard HTTP API — zero heavy SDK bloat)
  - Go `html/template` + `text/template` embedded templates for verification, org invite, password reset, blocked-action alert, rollback-failure alert, and quota alerts.
- **Webhook Signing:** Outgoing webhooks include `X-AgentUndo-Timestamp`, `X-AgentUndo-Event`, and `X-AgentUndo-Signature: v1=<hmac-sha256>` plus SSRF protection (block link-local/private metadata IPs `169.254.169.254`, loopback, RFC1918 unless explicitly allowed in dev via `ALLOW_PRIVATE_WEBHOOKS=true`).

#### 6.3.5 Pluggable Billing Service (`billing_db`, `proto/billing/v1/billing.proto`, Stripe)
Strictly gated behind **`BILLING_ENABLED=true|false`** (default `false` in OSS/self-hosted):
- When `BILLING_ENABLED=false`:
  - `BillingService` is not mounted; `billing_db` connection is skipped; `QuotaEnforcer` uses `NoopQuotaEnforcer` (unlimited actions/members/retention). Zero Stripe keys required.
- When `BILLING_ENABLED=true`:
  - Owns `billing_db` exclusively:
    - `plans` (`id TEXT PK` — `free`, `pro`, `team`, `enterprise`, `stripe_price_id TEXT`, `monthly_action_limit BIGINT`, `retention_days INTEGER`, `max_members INTEGER`, `allow_approvals BOOLEAN`, `allow_multi_approver BOOLEAN`, `allow_native_connectors BOOLEAN`, `allow_webhook_adapters BOOLEAN`, `allow_sso BOOLEAN`)
      - Default seeded tiers: **`free`** (1,000 actions/mo, 3-day retention, 1 seat, core adapters only), **`pro`** (\$79/mo, 25,000 actions/mo, 30-day retention, 5 seats, native connectors + Slack 1-click approvals), **`team`** (\$249/mo, 150,000 actions/mo, 90-day retention, 20 seats, + custom webhook adapters + multi-approver/channel routing + audit export).
    - `subscriptions` (`org_id UUID PK`, `stripe_customer_id TEXT UNIQUE`, `stripe_subscription_id TEXT UNIQUE`, `plan_id TEXT REFERENCES plans(id)`, `status TEXT` — `active`, `trialing`, `past_due`, `canceled`, `current_period_start`, `current_period_end`, `cancel_at_period_end BOOLEAN`, `updated_at`)
    - `usage_buckets` (`org_id UUID`, `period_start TIMESTAMPTZ`, `metric TEXT` — `actions_intercepted`, `snapshot_bytes`, `count BIGINT`, `synced_to_stripe_at TIMESTAMPTZ`, `PRIMARY KEY (org_id, period_start, metric)`)
    - `stripe_events` (`event_id TEXT PRIMARY KEY`, `event_type TEXT`, `processed_at TIMESTAMPTZ`) — guarantees idempotent webhook processing.
  - **RPCs (`BillingService`):** `GetSubscription`, `ListPlans`, `GetUsage`, `CreateCheckoutSession`, `CreateBillingPortalSession`.
  - **HTTP Webhook Endpoint:** `POST /webhooks/stripe` on `chi` (bypasses Connect auth middleware; verifies `Stripe-Signature` header via HMAC-SHA256 using `STRIPE_WEBHOOK_SECRET`; records `event_id` in `stripe_events` inside `InTx` to prevent duplicate processing).
  - **Quota Enforcement (`QuotaEnforcer`) *(builder-check call)*:** Hard monthly action quotas gate at **`StartRun`** (never rejecting `RecordAction` after a mutation already executed downstream, and **never** blocking `RollbackRun`/`RollbackToSeq` even when over quota). Soft warnings emit `QUOTA_WARNING` notifications at 80% and 100% usage.

#### 6.3.6 Redis Cache & Rate Limiting (`pkg/ratelimit`, `redis:8-alpine`)
- Optional (`REDIS_URL`): falls back cleanly to an in-memory token bucket when unset (self-host friendly!).
- Uses `redis:8-alpine` (already in your `kiri`) for:
  - Per-API-key / per-org sliding-window rate limiting on Connect-Go & Ingest endpoints.
  - Short-TTL (60s) read-through cache for validated `au_...` API keys and org plan quotas (explicitly invalidated via NATS event on key revocation or plan change).

#### 6.3.7 Observability (`pkg/telemetry`)
- Wired cleanly into your existing `kiri` images (`jaegertracing/jaeger:2.22.0`, `prom/prometheus:latest`, `grafana/grafana:latest`) under an optional `observability` compose profile:
  - **OpenTelemetry Tracing (`OTEL_EXPORTER_OTLP_ENDPOINT`):** Propagates trace context across Connect-Go RPCs (`otelconnect`), NATS JetStream headers, and `pgx` queries.
  - **Prometheus Metrics (`GET /metrics` on internal admin port or authenticated route):** Action counts by `classification`/`status`/`adapter`, intercept latency histograms, rollback success/failure counters, JetStream consumer lag, and active `WatchRun` streams.

#### 6.3.8 Blast-Radius Rules, Environment-Specific Policies, & Bulk Rollback *(user decision 3A)*
- **Environment-Specific Policies (`policy_db`, `journal_db`, `auth_db`):**
  - Migrate `policy_db.policies` primary key from `(tenant_id)` to `(tenant_id, environment)` (default `'default'`; Team plan unlocks named environments such as `'staging'` and `'production'`), and add `environment TEXT NOT NULL DEFAULT 'default'` to `policy_versions`, `journal_db.runs`, and `auth_db.api_keys`.
  - Additive optional `string environment` field on `PolicyService` RPCs (`GetPolicy`, `UpdatePolicy`, `TestPolicy`, `ListPolicyVersions`) and `RunService.ListRuns` — omitting it defaults to `"default"`, preserving 100% backwards compatibility with Stage 0 clients.
- **Bulk Rollback (`RunService.BulkRollbackRuns`):**
  - Additive RPC on `journal.v1.RunService` (gated to Team tier when `BILLING_ENABLED=true`) accepting `repeated string run_ids` (bounded max 25 per request) and executing idempotent rollbacks sequentially in reverse chronological `created_at` order, returning per-run rollback reports without silently swallowing failures.
- **Blast-Radius Controls (`pkg/policy`, `pkg/service/intercept.go`):**
  - Extend `policy.Config` with `BlastRadius.MaxWritesPerRun int` (default `0` = unlimited; counts non-read-only executed actions for `run_id` and blocks or escalates via `BlastRadius.OnLimitExceeded`: `"BLOCK"` default or `"REQUIRE_APPROVAL"`).
  - `Rule` gains optional approval-routing fields: `RequiredApprovals int` (default `1`; Team tier supports `>= 2`), `ApprovalChannelID string` (optional Slack channel ID override, e.g., Finance channel for Stripe, Eng channel for Postgres), and `ApproverRoles []string` (optional RBAC role filter for Dashboard and mapped Slack approvers).
  - `pkg/policy` adds `RequireApproval Classification = "REQUIRE_APPROVAL"` alongside `READ_ONLY`, `REVERSIBLE`, and `IRREVERSIBLE`.

#### 6.3.9 Human-in-the-Loop Approvals & Slack Interactive Gate (`proto/approval/v1`, `approval_db`, `POST /webhooks/slack/interactions`)
*(Pulled into Wave 2 as the #1 SaaS MVP conversion trigger; backed by `approval_db` + `pkg/events` rather than an in-process `sync.Map` so multi-replica `cmd/monitoring` instances stay consistent and Slack + Dashboard approvals stay synchronized.)*
- **Database (`approval_db`):**
  - `approval_requests` (`id UUID PK`, `org_id UUID`, `run_id UUID`, `client_request_id TEXT`, `tool_name TEXT`, `adapter_name TEXT`, `arguments_json JSONB`, `risk_summary_json JSONB`, `required_approvals INTEGER NOT NULL DEFAULT 1`, `approval_channel_id TEXT`, `approver_roles TEXT[]`, `slack_channel_id TEXT`, `slack_message_ts TEXT`, `status TEXT` — `PENDING`/`APPROVED`/`DENIED`/`EXPIRED`, `expires_at TIMESTAMPTZ`, `created_at TIMESTAMPTZ`, `resolved_at TIMESTAMPTZ`, `UNIQUE (run_id, client_request_id)`).
  - `approval_votes` (`id UUID PK`, `request_id UUID REFERENCES approval_requests(id) ON DELETE CASCADE`, `reviewer_id TEXT NOT NULL`, `reviewer_source TEXT NOT NULL` — `DASHBOARD`/`SLACK`, `decision TEXT NOT NULL` — `APPROVE`/`DENY`, `note TEXT`, `created_at TIMESTAMPTZ`, `UNIQUE (request_id, reviewer_id)` — guarantees atomic first-click-wins idempotency per reviewer even on concurrent Slack double-clicks).
- **Pause & Resume Flow:**
  - When a call classifies as `REQUIRE_APPROVAL` (from a policy rule, blast-radius cap, or Stage 3 adapter `RiskEvaluator`), the proxy holds open Connect-Go server-streaming RPC `ApprovalService.RequestAndWatchApproval` (exempt from HTTP `WriteTimeout` via `http.NewResponseController`, idempotent by `(run_id, client_request_id)`, flushing initial `PENDING` frame immediately) up to `approval_timeout` (default 5m; fail-closed `BLOCKED` on timeout or denial).
  - `ApprovalService` persists the `approval_requests` row and publishes `agent.events.approval.requested` onto `pkg/events`. `cmd/worker` (or in-process bus) resolves the org's Slack bot token from `KeystoreService` (via `slack_installations`, or `SLACK_BOT_TOKEN` in single-tenant self-host) and sends a Slack Block Kit message (`POST https://slack.com/api/chat.postMessage`) displaying tool name, target system, risk summary/arguments, and interactive `[Approve]` (`action_id: "approve_action"`) / `[Reject]` (`action_id: "reject_action"`) buttons with `value: approval_request_id`, storing `slack_channel_id` and `slack_message_ts`.
  - **Slack Interactive Webhook (`POST /webhooks/slack/interactions` on `cmd/monitoring` `chi` router) *(user decision 2A)*:** Bypasses Connect auth middleware; strictly verifies `X-Slack-Signature` and `X-Slack-Request-Timestamp` via HMAC-SHA256 using `SLACK_SIGNING_SECRET` (rejecting requests older than 5 minutes); verifies `payload.team.id` matches the `slack_installations.team_id` of `approval_request.org_id` (preventing cross-tenant spoofing); when `approver_roles` is empty, trusts any member in that Slack channel (teams restrict via private channels like `#agent-approvals`), and when `approver_roles` is set (Team tier), validates `payload.user.id` via `slack_user_links` → `auth_db.memberships`; records the vote inside `approval_db.InTx` (any `DENY` resolves immediately to `DENIED`; `APPROVE` resolves to `APPROVED` once distinct approve votes `>= required_approvals`), publishes `agent.events.approval.decided` to wake waiting streams across replicas, and immediately posts to Slack `response_url` replacing the buttons with *"Approved by @user"* / *"Rejected by @user"* (or *"1/2 approvals — Approved by @user"* until quorum is met).
  - **Post-approval execution & Rollback Eligibility *(builder-check call)*:**
    - Once `APPROVED`, the tool call executes directly without requiring a reversible `before_state` snapshot (best-effort snapshot + inverse plan captured right after approval if an adapter supports it); `journal_db.actions` stores nullable `approved_by` and `approval_ref`, exposed as optional additive fields on `journal.v1.Action` alongside `snapshots_pruned_at`.
    - `ListRollbackCandidates` includes `classification IN ('REVERSIBLE', 'REQUIRE_APPROVAL') AND inverse_plan_json IS NOT NULL` (rolling back approved actions that *did* produce an inverse plan, such as escalated 60-row Postgres `UPDATE`s or HubSpot batches), while `REQUIRE_APPROVAL` actions with `inverse_plan_json IS NULL` (e.g., approved `DROP TABLE` or Stripe refund) are reported as `SKIPPED_NON_REVERSIBLE_APPROVED` without forcing `PARTIAL_ROLLBACK`.
  - **Zero-server local SQLite mode:** `REQUIRE_APPROVAL` fails closed (`BLOCKED`) when running locally without a server (stdio framing is never interrupted for terminal prompts).

---

### 6.4 Wave 3 — Scale Storage & Enterprise Compliance

1. **S3 / R2 Snapshot Offload (`pkg/storage`) *(includes builder-check call)*:**
   - Large `before_state_json`, `after_state_json`, and `inverse_plan_json` payloads above a threshold (default `65536` bytes) are compressed (zstd/gzip) and stored in S3/Cloudflare R2/MinIO with content-addressed keys (`s3://<bucket>/<org_id>/<run_id>/<action_id>/<field>.zst`), storing only a compact `$blob_ref` pointer in `journal_db`.
   - `RunService.ListActions` keeps RPC payloads bounded by returning inline JSON when stored inline or compact offloaded flags (`before_state_offloaded`, `after_state_offloaded`) when offloaded, paired with an additive `RunService.GetActionSnapshot(action_id, field)` RPC for on-demand dashboard diff loading. `RollbackRun`, `RollbackToSeq`, and `BeginRollback` hydrate offloaded `inverse_plan_json` transparently from `pkg/storage`.
2. **Compliance Audit Export (`pkg/export`):**
   - Async `cmd/worker` job generating signed CSV/JSON run/action audit bundles (stored temporarily in object storage with expiring download URLs) + webhook SIEM streaming.

---

### 6.5 Docker / `kiri` Compose Profiles & Configuration

Keep `compose.yaml` clean with **Compose profiles** so solo devs only spin up what they need:
- **Default (`make db`):** `postgres:19-alpine` on `127.0.0.1:5433:5432` (volume `monitoring-postgres-data`).
- **Profile `platform` (`kiri compose --profile platform up -d`):** Adds `nats:2.11-alpine` (`-js`, ports `4222`, `8222`), `redis:8-alpine` (`6379`), `axllent/mailpit:latest` (SMTP `1025`, UI `8025`), and `worker`.
- **Profile `observability` (`kiri compose --profile observability up -d`):** Adds `jaegertracing/jaeger:2.22.0` (OTLP `4317`, UI `16686`), `prom/prometheus:latest` (`9090`), and `grafana/grafana:latest` (`3001`).

New environment variables (added progressively per wave, synced to `.env.example`):
- Wave 1: `AUTO_MIGRATE`, `AGENT_UNDO_DB_PATH`
- Wave 2: `AGENT_UNDO_SERVER_URL`, `AGENT_UNDO_API_KEY`, `AUTH_DATABASE_URL`, `KEYSTORE_DATABASE_URL`, `NOTIFICATION_DATABASE_URL`, `BILLING_DATABASE_URL`, `APPROVAL_DATABASE_URL`, `AUTH_MODE`, `ALLOW_SIGNUP`, `BOOTSTRAP_ADMIN_EMAIL`, `BOOTSTRAP_ADMIN_PASSWORD`, `ALLOW_SERVER_LOCAL_ADAPTERS`, `JWT_SIGNING_KEY`, `KEYSTORE_MASTER_KEY`, `GITHUB_CLIENT_ID`/`SECRET`, `GOOGLE_CLIENT_ID`/`SECRET`, `SLACK_CLIENT_ID`/`SECRET`, `SLACK_BOT_TOKEN`, `SLACK_SIGNING_SECRET`, `SLACK_APPROVAL_CHANNEL`, `APPROVAL_TIMEOUT`, `NATS_URL`, `REDIS_URL`, `EMAIL_PROVIDER`, `SMTP_HOST`/`PORT`/`USER`/`PASS`/`FROM`, `RESEND_API_KEY`, `ALLOW_PRIVATE_WEBHOOKS`, `DEFAULT_RETENTION_DAYS`, `BILLING_ENABLED`, `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, `OTEL_EXPORTER_OTLP_ENDPOINT`
- Wave 3: `S3_ENDPOINT`/`BUCKET`/`ACCESS_KEY`/`SECRET_KEY`, `SNAPSHOT_OFFLOAD_THRESHOLD_BYTES`

---

## 7. What's Left to the Builder

- Exact SQLite migration files mirroring `policy_db` and `journal_db` schemas in `pkg/db/sqlite/migrations/`.
- Exact Connect-Go message field numbers and pagination cursor formats inside `proto/{ingest,auth,notification,billing,approval}/v1/*.proto`.
- Exact email HTML template markup and Slack Block Kit JSON layouts in `pkg/email/` and `pkg/notify/`.
- Exact default plan tier numbers (Free/Pro/Team limits) seeded into `billing_db.plans` (configurable via env/seed SQL).
- Exact Prometheus histogram bucket boundaries and OTel span attribute names.
