# Monitoring / `agent-undo` Architecture, Usage & Self-Testing Guide

> Covers the complete Wave 1 + Wave 2 platform on branch `feat/saas`.

---

## 1. System Architecture Diagram (1-Binary-Per-DB + Gateway)

Only **`cmd/gateway`** binds a public host port (`:8080`). Every domain binary sits on the private network, connects to **exactly one PostgreSQL database**, and rejects any request without a valid HMAC-SHA256 `X-Internal-*` signature (`INTERNAL_AUTH_SECRET`, ±30s skew) and least-privilege caller allowlist.

```mermaid
flowchart TD
    Frontend["Web Frontend (Connect-Web Browser)"]
    CLI["agent-undo CLI (Developer Laptop)"]
    Stripe["Stripe Webhooks"]

    subgraph Edge["Public Entrypoint (Host Port :8080)"]
        GW["cmd/gateway (CORS, Security Headers, Cookie Bridge, Rate Limits, Auth+RBAC, HMAC Signer, Streaming Proxy)"]
    end

    subgraph Services["Private Domain Binaries (Zero Exposed Host Ports)"]
        Auth["cmd/auth (AuthService)"]
        Policy["cmd/policy (PolicyService)"]
        Journal["cmd/journal (RunService + IngestService)"]
        Notify["cmd/notification (NotificationService)"]
        Billing["cmd/billing (BillingService + /webhooks/stripe — Optional Profile)"]
    end

    subgraph Infra["Data & Async Infrastructure"]
        AuthDB[("auth_db")]
        PolicyDB[("policy_db")]
        JournalDB[("journal_db")]
        NotifyDB[("notification_db")]
        BillingDB[("billing_db")]
        Redis[("Redis (Cache + Rate Limit)")]
        NATS[["NATS JetStream (AGENT_EVENTS, JOBS_*, DLQ)"]]
    end

    subgraph Async["Background Worker & Observability"]
        Worker["cmd/worker (Consumers + Advisory-Locked Crons)"]
        Mailpit["Mailpit / Resend / SMTP"]
        Webhooks["Slack / Discord / PagerDuty / Signed Webhooks"]
        Obs["Jaeger / Prometheus / Grafana (observability profile)"]
    end

    Frontend -->|"HTTPS + Bearer JWT + au_refresh HttpOnly Cookie + X-Org-ID"| GW
    CLI -->|"HTTPS + Bearer au_live_... API Key"| GW
    Stripe -->|"POST /webhooks/stripe (Raw Body + Stripe-Signature)"| GW

    GW -->|"Signed X-Internal-*"| Auth
    GW -->|"Signed X-Internal-*"| Policy
    GW -->|"Signed X-Internal-*"| Journal
    GW -->|"Signed X-Internal-*"| Notify
    GW -->|"Signed X-Internal-* or Raw Stripe Webhook"| Billing
    GW --> Redis
    NATS -->|"auth.invalidated"| GW

    Auth --> AuthDB
    Policy --> PolicyDB
    Journal --> JournalDB
    Notify --> NotifyDB
    Billing --> BillingDB

    Journal -->|"Internal RPC: GetPolicy / ResolveConnectorSecret"| Policy
    Journal -.->|"Optional Internal RPC: CheckStartRun"| Billing
    Auth -.->|"Optional Internal RPC: CheckAddMember"| Billing
    Billing -.->|"Optional Internal RPC: CountOrgMembers"| Auth

    Auth -->|"auth.invalidated, verify_email, org_invite"| NATS
    Policy -->|"policy.updated"| NATS
    Journal -->|"action.recorded, rollback.*, run.*"| NATS
    Notify -->|"jobs.email.send, jobs.webhook.deliver"| NATS
    Billing -->|"quota.warning, auth.invalidated"| NATS

    NATS --> Worker
    Worker --> JournalDB
    Worker --> AuthDB
    Worker --> NotifyDB
    Worker -.-> BillingDB
    Worker --> Mailpit
    Worker --> Webhooks
    Services -.->|"OTLP Traces + /metrics"| Obs
```

---

## 2. How Key Flows Work

### 2.1 Web Frontend Auth Flow (XSS-Safe + CSRF-Safe)

```mermaid
sequenceDiagram
    participant Browser as Web Frontend (Browser)
    participant GW as cmd/gateway (:8080)
    participant Auth as cmd/auth (auth_db)
    participant Policy as cmd/policy (policy_db)

    Browser->>GW: POST /auth.v1.AuthService/Login (credentials: include, X-Auth-Cookie-Mode: 1)
    GW->>GW: Per-IP brute-force rate limit + strip X-Internal-*
    GW->>Auth: Signed X-Internal-Service + Login payload
    Auth-->>GW: 200 OK { accessToken, refreshToken, user }
    GW-->>Browser: 200 OK { accessToken, user } + Set-Cookie: au_refresh (HttpOnly, SameSite=Lax)

    Note over Browser: Stores accessToken in JS memory only (never localStorage)

    Browser->>GW: POST /policy.v1.PolicyService/GetPolicy (Bearer accessToken + X-Org-ID)
    GW->>Auth: AuthenticateBearer (cached in Redis/Memory; evicted via NATS)
    GW->>Policy: Signed X-Internal-Principal + GetPolicy
    Policy-->>GW: 200 OK { policy }
    GW-->>Browser: 200 OK { policy }

    Note over Browser: After 15m (or on page reload)
    Browser->>GW: POST /auth.v1.AuthService/RefreshToken (Origin + au_refresh cookie)
    GW->>GW: Validate Origin against CORS_ALLOWED_ORIGINS (CSRF check)
    GW->>Auth: Inject refreshToken from cookie + Signed X-Internal-Service
    Auth-->>GW: 200 OK { newAccessToken, rotatedRefreshToken }
    GW-->>Browser: 200 OK { newAccessToken } + Updated Set-Cookie: au_refresh
```

### 2.2 Developer CLI Login (`agent-undo login`) & Remote MCP Proxy (`--server`)

```mermaid
sequenceDiagram
    participant Dev as Developer Terminal (agent-undo)
    participant Browser as Web Dashboard (/cli/authorize)
    participant GW as cmd/gateway
    participant Auth as cmd/auth
    participant Journal as cmd/journal
    participant MCP as Local MCP Server (Laptop)

    Dev->>GW: agent-undo login --server https://api... -> StartDeviceAuth
    GW->>Auth: StartDeviceAuth (stores SHA-256 device_code_hash)
    Auth-->>Dev: verification_uri_complete + user_code (XXXX-XXXX)
    Browser->>GW: Developer approves -> ApproveDeviceAuth (Bearer JWT + X-Org-ID)
    GW->>Auth: Mints scoped au_live_... key, encrypts with ENCRYPTION_KEY
    Dev->>GW: PollDeviceAuth (device_code)
    GW->>Auth: Atomically marks CONSUMED + clears encrypted key -> returns au_live_... once
    Note over Dev: Saves server_url, org_id, api_key to ~/.config/agent-undo/config.json (0600)

    Dev->>GW: agent-undo proxy -> IngestService.GetEffectivePolicy (Bearer au_live_...)
    GW->>Journal: Signed Principal -> GetEffectivePolicy
    Note over Dev,MCP: Captures before-state locally -> executes MCP tool -> captures after-state
    Dev->>GW: IngestService.RecordAction (seq_num + snapshots + inverse plan)
    GW->>Journal: Persists to journal_db + publishes agent.events.action.recorded to NATS
```

---

## 3. How It Is Used

### Mode A: Solo Developer (Zero-Server Local SQLite)
No Docker, no Postgres, no server required. Everything stays in `~/.local/share/agent-undo/undo.db`.

```bash
# Install CLI from GitHub Releases (or build locally with `make build-cli`)
curl -fsSL https://raw.githubusercontent.com/firstaxel/monitoring/main/scripts/install-cli.sh | sh

# Generate starter fail-closed ./policy.json + Claude Code / Cursor MCP config snippets
agent-undo init

# Wrap any stdio MCP server
agent-undo proxy --policy ./policy.json -- <your-mcp-server-cmd>

# Inspect and roll back runs locally
agent-undo runs
agent-undo inspect <run-id>
agent-undo rollback <run-id>
```

### Mode B: Self-Hosted Team Stack (`scripts/install-server.sh`)
Deploys the full 1-binary-per-DB stack behind `cmd/gateway` with auto-generated secrets (`0600` `.env`):

```bash
# From a git checkout (builds images locally) or remote curl | sh with --image
sh scripts/install-server.sh --dir ./agent-undo-stack --port 8080

# Optional add-ons:
#   --with-billing          Enable cmd/billing + Stripe webhook support
#   --with-observability    Add Jaeger (:16686), Prometheus (:9090), Grafana (:3001)
#   --non-interactive       Generate all secrets & bootstrap admin password automatically
#   --dry-run               Preview exact plan without writing files or starting containers
```

### Mode C: Developer Connecting CLI to Cloud or Self-Hosted Server
```bash
# Option 1: Browser/Device-Code login (once frontend /cli/authorize is wired)
agent-undo login --server http://localhost:8080

# Option 2: Direct API key login (works immediately today!)
agent-undo login --server http://localhost:8080 --api-key au_live_...

# Check resolved mode & credentials (never prints plaintext key)
agent-undo whoami

# Run proxy / inspect / rollback against the remote server (uses saved ~/.config/agent-undo/config.json)
agent-undo proxy -- <your-mcp-server-cmd>
agent-undo runs
agent-undo rollback <run-id>

# Force local SQLite even while logged in
agent-undo runs --local

# Remove saved credentials
agent-undo logout
```

**CLI Mode Resolution Priority:**
1. `--local` → local SQLite
2. `--server` / `--api-key` flags
3. `AGENT_UNDO_SERVER_URL` / `AGENT_UNDO_API_KEY` env vars
4. `~/.config/agent-undo/config.json` (`0600`, saved by `agent-undo login`)
5. `JOURNAL_DATABASE_URL` / `DATABASE_URL` → direct Postgres
6. Default local SQLite (`~/.local/share/agent-undo/undo.db`)

---

## 4. Step-by-Step Self-Testing Guide

Follow these 5 layers in order to verify everything yourself.

### Step 1: Run the Automated Go Test Suite, Linter & Full Build (Zero Docker)
```bash
make lint
make build
make test
```
What this verifies automatically (**16 test packages**, `-race` enabled):
- `pkg/secretbox` (AES-256-GCM key parsing, tamper/wrong-key detection)
- `pkg/netutil` (SSRF IP blocking + cross-origin redirect header stripping)
- `pkg/middleware` (RBAC, API key scopes, HMAC internal auth signing/verification/skew/replay, per-procedure internal caller allowlists)
- `pkg/events` & `pkg/ratelimit` (fan-out isolation, DLQ routing, sliding-window limits, cache invalidation)
- `pkg/notify` & `pkg/email` (HMAC webhook signing, SSRF blocking, retries, HTML template escaping)
- `pkg/billing` (Stripe HMAC rotation/replay, `NoopQuotaEnforcer` & `StripeQuotaEnforcer` 80%/100% warnings)
- `pkg/service` (user-scoped `Logout` revocation, out-of-order Stripe checkout/subscription handling, custom `STRIPE_METER_EVENT_NAME`)
- `pkg/telemetry` (no-op mode, fail-closed TLS OTLP parsing, Prometheus metrics, W3C trace headers)
- `pkg/cliconfig` (atomic `0600` credential persistence)
- `pkg/gateway` (header anti-spoofing, internal RPC denial, single security headers, CORS, `au_refresh` cookie CSRF/logout, brute-force/auth-miss/org rate limits, body-size bypass defense, Stripe webhook passthrough, `WatchRun` streaming flush)
- `pkg/db/sqlite` (Wave 1 + `connector_secrets` + `snapshots_pruned_at` pruning + multi-replica DB-backed `rollback_leases` handoff)
- `pkg/workerjobs` (consumer fan-out + advisory-locked retention/billing/auth cron jobs)
- `e2e` (SQLite CLI + remote fail-closed proxy + `login`/`whoami`/`logout`/`--local` + installer `--dry-run` checks)

### Step 2: Test Zero-Server Local CLI Mode Yourself
```bash
TMP_DIR=$(mktemp -d)
./bin/agent-undo init --policy "$TMP_DIR/policy.json"
./bin/agent-undo runs --db "$TMP_DIR/undo.db"
./bin/agent-undo whoami --local
rm -rf "$TMP_DIR"
```
Expected: `policy.json` created with `allowed_roots: ["."]`, `runs` lists zero runs cleanly with no Postgres running, `whoami --local` prints `sqlite`.

### Step 3: Dry-Run Both `curl | sh` Installer Scripts
```bash
sh -n scripts/install-cli.sh && sh -n scripts/install-server.sh
sh scripts/install-cli.sh --version v0.1.0 --dry-run
sh scripts/install-server.sh --dir /tmp/test-stack --non-interactive --dry-run
```
Expected: Clean POSIX syntax, exact release URL & checksum verification plan for CLI, exact Compose profiles & secret generation plan for server.

### Step 4: Boot the Full Split Stack Locally & Smoke-Test Live Flows
> **Note:** If you previously ran Wave 1 with `monitoring-postgres-data`, Postgres skips `init-dbs.sql` on non-empty volumes. Either start with a fresh volume (`kiri compose down -v` / `docker compose down -v`) or create `auth_db`, `notification_db`, and `billing_db` manually once.

```bash
# 1. Start the full split stack (gateway, auth, policy, journal, notification, worker, postgres, nats, redis, mailpit)
sh scripts/install-server.sh --dir ./local-stack --port 8080 --non-interactive

# 2. Check gateway health (readiness probes all downstream services)
curl -i http://127.0.0.1:8080/livez
curl -i http://127.0.0.1:8080/readyz
```

**Verify Security Boundaries Live:**
```bash
# A. Internal-only RPC MUST be denied externally (expect 403 / permission_denied)
curl -i -X POST http://127.0.0.1:8080/auth.v1.AuthService/AuthenticateBearer \
  -H 'Content-Type: application/json' \
  -d '{"token":"fake"}'

# B. Spoofed X-Internal-* headers MUST be stripped & rejected (expect 401 / unauthenticated)
curl -i -X POST http://127.0.0.1:8080/policy.v1.PolicyService/GetPolicy \
  -H 'Content-Type: application/json' \
  -H 'X-Internal-Service: gateway' \
  -H 'X-Internal-Signature: deadbeef' \
  -d '{}'

# C. Public /metrics MUST NOT be exposed on :8080 (expect 404)
curl -i http://127.0.0.1:8080/metrics
```

**Verify Auth, Cookie Bridge, API Key & CLI Login Live:**
```bash
# Read the generated bootstrap admin credentials from ./local-stack/.env
grep BOOTSTRAP_ADMIN ./local-stack/.env

# 1. Browser Cookie-Mode Login (inspect Set-Cookie: au_refresh and confirm refreshToken is stripped from JSON!)
curl -i -X POST http://127.0.0.1:8080/auth.v1.AuthService/Login \
  -H 'Content-Type: application/json' \
  -H 'Origin: http://localhost:3000' \
  -H 'X-Auth-Cookie-Mode: 1' \
  -c /tmp/au_cookies.txt \
  -d '{"email":"admin@localhost","password":"<BOOTSTRAP_ADMIN_PASSWORD>"}'

# 2. CSRF protection check: RefreshToken with cookie & NO Origin MUST fail (expect 403)
curl -i -X POST http://127.0.0.1:8080/auth.v1.AuthService/RefreshToken \
  -H 'Content-Type: application/json' \
  -b /tmp/au_cookies.txt \
  -d '{}'

# 3. RefreshToken WITH allowlisted Origin MUST succeed and rotate au_refresh
curl -i -X POST http://127.0.0.1:8080/auth.v1.AuthService/RefreshToken \
  -H 'Content-Type: application/json' \
  -H 'Origin: http://localhost:3000' \
  -b /tmp/au_cookies.txt -c /tmp/au_cookies.txt \
  -d '{}'

# 4. List orgs using the accessToken returned above
curl -s -X POST http://127.0.0.1:8080/auth.v1.AuthService/ListOrgs \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer <ACCESS_TOKEN>' \
  -d '{}'

# 5. Mint a scoped CLI API key (bootstrap admin is already email-verified!)
curl -s -X POST http://127.0.0.1:8080/auth.v1.AuthService/CreateAPIKey \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer <ACCESS_TOKEN>' \
  -H 'X-Org-ID: <ORG_ID>' \
  -d '{"name":"dev-laptop","scopes":["proxy:write","runs:read","runs:rollback"]}'

# 6. Log in the CLI using the returned au_live_... key and inspect remote runs!
./bin/agent-undo login --server http://127.0.0.1:8080 --api-key <AU_LIVE_KEY>
./bin/agent-undo whoami
./bin/agent-undo runs
```

**Verify Async Emails (Mailpit) & Observability:**
- Open Mailpit Web UI at `http://127.0.0.1:8025` — register a new user via `AuthService.Register` and confirm the verification email arrives via `cmd/auth` → NATS `JOBS_EMAIL` → `cmd/worker` → Mailpit!
- If started with `--with-observability`: open Jaeger at `http://127.0.0.1:16686`, Prometheus at `http://127.0.0.1:9090`, and Grafana at `http://127.0.0.1:3001`.

### Step 5: Clean Up Local Test Stack
```bash
docker compose -f ./local-stack/compose.yaml --env-file ./local-stack/.env --profile platform down -v
rm -rf ./local-stack /tmp/au_cookies.txt
./bin/agent-undo logout
```
