# Design: Open-Core & SaaS Platform Services Roadmap (`monitoring` / `agent-undo`)

**Date:** 2026-12-31  
**Status:** Approved  
**Builds On:** [2026-12-31-agent-undo-design.md](2026-12-31-agent-undo-design.md) (implemented on `main` @ `4bad3f4`)

---

## 1. Intent & Why

The core deterministic rollback & MCP proxy foundation is complete and live-verified: `bin/monitoring` (Connect-Go control-plane API server), `bin/agent-undo` (standalone CLI + stdio MCP proxy), fail-closed policy engine, four adapters (`rest`, `filesystem`, `postgres`, `generic`), cross-process `WatchRun` via PostgreSQL `LISTEN`/`NOTIFY`, and database-per-service isolation (`policy_db`, `journal_db`).

The goal of this next phase is to evolve the repository into an **Open-Core product released in clean waves**:

1. **Wave 1 — Open-Source Zero-Server & Self-Host Foundation:** Remove all adoption friction for solo developers and self-hosting teams. A developer should be able to run `agent-undo proxy` locally in 30 seconds with **zero Postgres and zero server** (embedded SQLite + `agent-undo init`), OR self-host the existing Postgres stack with a single `kiri compose up` / `docker compose up` via embedded auto-migrations.
2. **Wave 2 — Auth, Remote Ingest (`--server`), Hosted SaaS & Platform Services:** Start with self-contained **`AuthService`** (`auth_db`, users/orgs/RBAC, `au_...` API keys) + **`IngestService`** (`agent-undo --server` so developer laptops never hold raw Postgres credentials), then layer **NATS JetStream** durable background jobs/events (`cmd/worker`), **Notifications & Email**, optional **Stripe Billing** (disabled cleanly in OSS self-hosted mode via `BILLING_ENABLED=false`), **Usage Metering & Retention**, **Redis** caching/rate-limiting, and **OpenTelemetry Observability**.
3. **Wave 3 — Paid Team Governance Differentiation:** Add **Human-in-the-Loop Approvals** (pausing `IRREVERSIBLE` tool calls for Slack/Dashboard approval instead of only hard-blocking), **S3/R2 Snapshot Offload**, and **Compliance Exports** (CSV/JSON/SIEM).

All three waves are covered in the phased implementation plan so each wave can be executed sequentially when ready.

---

## 2. Open-Core Boundary (Free OSS vs Paid SaaS)

Easy zero-friction local adoption drives bottom-up developer trust and team upgrades, provided the boundary between individual productivity (free OSS) and team governance / zero-ops scale (paid SaaS) stays clear:

| Capability | Open Source (Local & Basic Self-Host) | Hosted SaaS (Pro / Team / Enterprise) |
|---|---|---|
| **CLI & MCP Proxy** | Full `agent-undo` binary, embedded SQLite default, `policy.json`, `--dry-run`, rollback, `agent-undo init` | Same CLI pointed at `--server https://api...` with scoped `au_...` API key |
| **Core Adapters** | `filesystem`, `rest`, `postgres`, `generic` | + Priority enterprise adapters (GitHub, Linear, S3, Kubernetes, Stripe) |
| **Auth & Orgs** | Own Go `AuthService` (email/password, scoped `au_...` API keys, basic single-org / optional `--auth-mode=disabled` for trusted local LAN) | Multi-org workspaces, RBAC (`OWNER`/`ADMIN`/`DEVELOPER`/`AUDITOR`), GitHub/Google OAuth, SSO/SAML |
| **Notifications & Email** | Local SMTP (`axllent/mailpit`) & generic signed webhook | Managed Email (Resend/SES/Postmark), Slack/Discord/PagerDuty rules & digests |
| **Background Jobs** | Optional in-process bus (minimal solo self-host) or NATS JetStream (`cmd/worker`) | Managed NATS JetStream worker fleet with DLQ replay & high concurrency |
| **Retention & Storage** | Short configurable retention (e.g., 14 days) in Postgres/SQLite | 90–365 day immutable audit logs, S3/R2 large-snapshot offload, SIEM/CSV export |
| **Billing & Quotas** | Disabled cleanly (`BILLING_ENABLED=false` → `NoopQuotaEnforcer`) | Stripe subscriptions, metered action quotas, self-serve billing portal |
| **High-Value Team Hook** | Hard-block `IRREVERSIBLE` calls | **Wave 3:** Human-in-the-loop Approve/Deny workflow via Slack & Dashboard |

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
- **Cross-database SQL joins:** Each new domain (`auth_db`, `billing_db`, `notification_db`) owns its own PostgreSQL database, migrations, and `sqlc` package, communicating across domains only via Go interfaces / Connect-Go RPCs / JetStream events.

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
| **1. Modular Services + Dedicated `cmd/worker` + NATS JetStream *(Selected)*** | One Go repo, strict DB-per-service (`policy_db`, `journal_db`, `auth_db`, `billing_db`, `notification_db`), Connect-Go protos, and 3 binaries (`cmd/agent-undo`, `cmd/monitoring`, `cmd/worker`). NATS JetStream (`nats:2.11-alpine`) powers async events/jobs behind a `pkg/events.Bus` interface (with in-process fallback for minimal solo self-host). | Minimal RAM/ops footprint; matches existing `kiri` images; zero JVM/Kafka overhead; clean OSS (`BILLING_ENABLED=false`) vs SaaS boundary; any domain can split into its own deployable binary later with zero proto/client changes. |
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
  ingest/v1/              # NEW: IngestService (remote agent-undo proxy -> gateway -> cmd/journal)
  auth/v1/                # NEW: AuthService (signup, login, OAuth, device-code CLI login, orgs, members, RBAC, API keys, internal token verification)
  notification/v1/        # NEW: NotificationService (channels, alert rules, delivery history, test send)
  billing/v1/             # NEW: BillingService (plans, subscription, usage summary, Stripe checkout/portal, internal quota check)
  approval/v1/            # NEW (Wave 3): ApprovalService (human-in-the-loop pause/approve/deny)

pkg/
  db/
    migrate/              # Embedded //go:embed migration runner for all DBs
    sqlite/               # Wave 1: Pure-Go SQLite implementation of PolicyRepository + JournalRepository
    policy/               # Existing policy_db
    journal/              # Existing journal_db
    auth/                 # Wave 2: auth_db (users, orgs, memberships, sessions, api_keys, oauth_accounts, device_auth_codes)
    notification/         # Wave 2: notification_db (channels, alert_rules, deliveries)
    billing/              # Wave 2: billing_db (plans, subscriptions, usage_buckets, stripe_events)
    approval/             # Wave 3: approval_db (approval_requests, approval_decisions)
  gateway/                # Lightweight reverse proxy, security headers, strict CORS, HttpOnly refresh cookie + Origin/CSRF, streaming proxy, signed internal principal forwarding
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
- `scripts/init-dbs.sql` initializes `policy_db`, `journal_db`, `auth_db`, `notification_db`, `billing_db`, and `approval_db` on fresh Postgres startup.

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
  - `api_keys` (`id UUID PK`, `org_id UUID`, `created_by UUID`, `name TEXT`, `key_prefix TEXT` e.g. `au_live_a1b2c3d4`, `key_hash TEXT UNIQUE` SHA-256, `scopes TEXT[]` e.g. `["proxy:write","runs:read","runs:rollback","policy:write"]`, `last_used_at`, `expires_at`, `revoked_at`, `created_at`)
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
- **Server downtime behavior *(builder-check call)*:** In `--server` mode, if `cmd/monitoring` is unreachable during a mutating `tools/call`, `agent-undo` **fails closed (`BLOCKED`)** rather than allowing unlogged mutations.
- **RPCs (`IngestService`):**
  - `GetEffectivePolicy(GetEffectivePolicyRequest) returns (GetEffectivePolicyResponse)` — returns active tenant `policy.Config` JSON + version (supports `if_none_match_version` caching).
  - `StartRun(StartRunRequest) returns (StartRunResponse)` — checks `QuotaEnforcer` before creating run.
  - `RecordAction(RecordActionRequest) returns (RecordActionResponse)` — atomically assigns `seq_num`, persists action to `journal_db`, publishes live `WatchRun` event, and emits JetStream event for metering/notifications. Never rejects due to quota after a mutation already executed.
  - `CompleteRun(CompleteRunRequest) returns (CompleteRunResponse)`
  - **Local rollback write-back *(builder-check call)*:** `BeginRollback`, `ReportRollbackStep`, and `FinishRollback` let `agent-undo rollback <run_id> --server <url>` acquire the server's advisory lock, fetch ordered rollback candidates + inverse plans, execute local filesystem/localhost rollbacks on the developer's machine, and report each `ROLLED_BACK` / `ROLLBACK_FAILED` step and final run status back to `journal_db`. Meanwhile, `agent-undo runs` and `agent-undo inspect` in `--server` mode call `RunService` directly with the `au_...` API key.
- **Multi-tenant server-side adapter security *(builder-check call)*:** When `AUTH_MODE=enforced` (multi-tenant server), `cmd/monitoring` disables host `filesystem` writes and `os.Getenv(AuthEnv)` lookups (unless `ALLOW_SERVER_LOCAL_ADAPTERS=true` for trusted single-tenant self-host). Server-side `RunService.RollbackRun` skips client-local `filesystem` actions with step status `SKIPPED_CLIENT_ONLY` (so local files are rolled back via `agent-undo rollback --server`), and executes server-side REST rollbacks strictly through an SSRF-hardened `http.Transport` using encrypted per-org connector credentials (`connector_secrets` table in `policy_db`, AES-256-GCM via `ENCRYPTION_KEY`).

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
  - `notification_channels` (`id UUID PK`, `org_id UUID`, `kind TEXT` — `EMAIL`, `SLACK`, `DISCORD`, `WEBHOOK`, `PAGERDUTY`, `name TEXT`, `config_encrypted BYTEA` AES-256-GCM encrypted webhook URL / secret / recipients, `enabled BOOLEAN`, `created_at`)
  - `alert_rules` (`id UUID PK`, `org_id UUID`, `channel_id UUID REFERENCES notification_channels(id) ON DELETE CASCADE`, `event_type TEXT` — `ACTION_BLOCKED`, `ROLLBACK_FAILED`, `ROLLBACK_COMPLETED`, `POLICY_UPDATED`, `QUOTA_WARNING`, `tool_pattern TEXT`, `enabled BOOLEAN`)
  - `notification_deliveries` (`id UUID PK`, `org_id UUID`, `channel_id UUID`, `event_id UUID`, `status TEXT` — `PENDING`, `DELIVERED`, `FAILED`, `attempts INTEGER`, `last_error TEXT`, `created_at`, `delivered_at`)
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
    - `plans` (`id TEXT PK` — `free`, `pro`, `team`, `enterprise`, `stripe_price_id TEXT`, `monthly_action_limit BIGINT`, `retention_days INTEGER`, `max_members INTEGER`, `allow_approvals BOOLEAN`, `allow_sso BOOLEAN`)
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

---

### 6.4 Wave 3 — High-Value Paid Team Differentiation

1. **Human-in-the-Loop Approvals (`proto/approval/v1`, `approval_db`) *(includes builder-check calls)*:**
   - Policy rules gain a 4th action mode: `REQUIRE_APPROVAL` (in addition to `READ_ONLY`, `REVERSIBLE`, `IRREVERSIBLE`).
   - When triggered during `InterceptCall`, the action enters `status = APPROVAL_PENDING`, emits `agent.events.approval.requested` (which dispatches interactive Approve/Deny buttons to Slack & Dashboard), and holds open a server-streaming RPC `ApprovalService.RequestAndWatchApproval` (exempt from HTTP `WriteTimeout` like `WatchRun`, idempotent by `(run_id, client_request_id)` so reconnects never double-prompt) up to `approval_timeout` (default 5m, fail-closed `BLOCKED` on timeout or denial).
   - **Post-approval execution:** Once approved, the tool call executes directly without requiring a reversible `before_state` snapshot (best-effort snapshot captured right after approval only if an adapter supports it).
   - **Zero-server SQLite mode:** `REQUIRE_APPROVAL` fails closed (`BLOCKED`) when running locally without a server.
2. **S3 / R2 Snapshot Offload (`pkg/storage`):**
   - Large `before_state_json` / `after_state_json` payloads above a threshold (e.g., 64 KiB) are compressed (zstd/gzip) and stored in S3/Cloudflare R2/MinIO with content-addressed keys (`s3://<bucket>/<org_id>/<run_id>/<action_id>/before.zst`), storing only a compact pointer in `journal_db` to keep Postgres fast and cheap at scale.
3. **Compliance Audit Export:**
   - Async `cmd/worker` job generating signed CSV/JSON run/action audit bundles (stored temporarily in object storage with expiring download URLs) + webhook SIEM streaming.

---

### 6.5 Docker / `kiri` Compose Profiles & Configuration

Keep `compose.yaml` clean with **Compose profiles** so solo devs only spin up what they need:
- **Default (`make db`):** `postgres:19-alpine` on `127.0.0.1:5433:5432` (volume `monitoring-postgres-data`).
- **Profile `platform` (`kiri compose --profile platform up -d`):** Adds `nats:2.11-alpine` (`-js`, ports `4222`, `8222`), `redis:8-alpine` (`6379`), `axllent/mailpit:latest` (SMTP `1025`, UI `8025`), and `worker`.
- **Profile `observability` (`kiri compose --profile observability up -d`):** Adds `jaegertracing/jaeger:2.22.0` (OTLP `4317`, UI `16686`), `prom/prometheus:latest` (`9090`), and `grafana/grafana:latest` (`3001`).

New environment variables (added progressively per wave, synced to `.env.example`):
- Wave 1: `AUTO_MIGRATE`, `AGENT_UNDO_DB_PATH`
- Wave 2: `AGENT_UNDO_SERVER_URL`, `AGENT_UNDO_API_KEY`, `AUTH_DATABASE_URL`, `NOTIFICATION_DATABASE_URL`, `BILLING_DATABASE_URL`, `AUTH_MODE`, `ALLOW_SIGNUP`, `BOOTSTRAP_ADMIN_EMAIL`, `BOOTSTRAP_ADMIN_PASSWORD`, `ALLOW_SERVER_LOCAL_ADAPTERS`, `JWT_SIGNING_KEY`, `ENCRYPTION_KEY`, `GITHUB_CLIENT_ID`/`SECRET`, `GOOGLE_CLIENT_ID`/`SECRET`, `NATS_URL`, `REDIS_URL`, `EMAIL_PROVIDER`, `SMTP_HOST`/`PORT`/`USER`/`PASS`/`FROM`, `RESEND_API_KEY`, `ALLOW_PRIVATE_WEBHOOKS`, `DEFAULT_RETENTION_DAYS`, `BILLING_ENABLED`, `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, `OTEL_EXPORTER_OTLP_ENDPOINT`
- Wave 3: `APPROVAL_DATABASE_URL`, `S3_ENDPOINT`/`BUCKET`/`ACCESS_KEY`/`SECRET_KEY`, `SNAPSHOT_OFFLOAD_THRESHOLD_BYTES`

---

## 7. What's Left to the Builder

- Exact SQLite migration files mirroring `policy_db` and `journal_db` schemas in `pkg/db/sqlite/migrations/`.
- Exact Connect-Go message field numbers and pagination cursor formats inside `proto/{ingest,auth,notification,billing,approval}/v1/*.proto`.
- Exact email HTML template markup and Slack Block Kit JSON layouts in `pkg/email/` and `pkg/notify/`.
- Exact default plan tier numbers (Free/Pro/Team limits) seeded into `billing_db.plans` (configurable via env/seed SQL).
- Exact Prometheus histogram bucket boundaries and OTel span attribute names.
