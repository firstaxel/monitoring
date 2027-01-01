# agent-undo

A fail-closed MCP (Model Context Protocol) tool-call firewall, pre-state snapshotter, and deterministic rollback engine for AI agents.

Run `agent-undo` locally with zero external dependencies using its embedded pure-Go SQLite journal (`~/.local/share/agent-undo/undo.db`), or self-host the `monitoring` API server with PostgreSQL.

## 60-Second Local Quickstart (SQLite, Zero Server)

### 1. Install or build

Install the latest release binary (macOS/Linux, SHA-256 verified):

```bash
curl -fsSL https://raw.githubusercontent.com/firstaxel/monitoring/main/scripts/install-cli.sh | sh
```

Or build from source:

```bash
go install ./cmd/agent-undo
# or build into ./bin/agent-undo
make build-cli
```

### 2. Initialize a fail-closed policy & client snippets

```bash
agent-undo init
```

This creates a starter `./policy.json` (`default_classification: "IRREVERSIBLE"`, filesystem snapshots scoped to `allowed_roots: ["."]`) if one does not already exist, and prints ready-to-paste MCP client snippets.

### 3. Wrap any stdio MCP server

```bash
agent-undo proxy --policy ./policy.json -- npx -y @modelcontextprotocol/server-filesystem .
```

All `tools/call` frames are classified in-flight:

- `READ_ONLY` calls pass straight through.
- `REVERSIBLE` calls are snapshotted before execution and journaled with an inverse plan (or run with `--dry-run` to snapshot without forwarding).
- `IRREVERSIBLE` calls are blocked before reaching the downstream server.

By default, runs and snapshots are stored locally in `~/.local/share/agent-undo/undo.db` (override with `--db <path>` or `AGENT_UNDO_DB_PATH`).

### 4. Inspect and roll back runs

```bash
# List recent runs
agent-undo runs

# Inspect actions, snapshots, and inverse plans for a run
agent-undo inspect <run_id>

# Roll back an entire run (or roll back actions after sequence N)
agent-undo rollback <run_id>
agent-undo rollback <run_id> --to-seq 3
```

## MCP Client Setup

Run `agent-undo init` to print snippets customized to your policy path, or paste one of the configurations below.

### Claude Code (`.mcp.json`)

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "agent-undo",
      "args": [
        "proxy",
        "--client", "claude-code",
        "--policy", "./policy.json",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "."
      ]
    }
  }
}
```

### Claude Desktop (`claude_desktop_config.json`)

Desktop apps do not inherit a project working directory. Replace `"."` in `policy.json`'s `filesystem.allowed_roots` with your absolute workspace directory (matching the path passed to `@modelcontextprotocol/server-filesystem`).

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "agent-undo",
      "args": [
        "proxy",
        "--client", "claude-desktop",
        "--policy", "/absolute/path/to/policy.json",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/absolute/path/to/workspace"
      ]
    }
  }
}
```

### Cursor (`.cursor/mcp.json`)

Desktop apps do not inherit a project working directory. Replace `"."` in `policy.json`'s `filesystem.allowed_roots` with your absolute workspace directory (matching the path passed to `@modelcontextprotocol/server-filesystem`).

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "agent-undo",
      "args": [
        "proxy",
        "--client", "cursor",
        "--policy", "/absolute/path/to/policy.json",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/absolute/path/to/workspace"
      ]
    }
  }
}
```

## Cloud / Self-Hosted Login

Connect the CLI to a self-hosted or cloud `agent-undo` gateway so runs, snapshots, and policies sync remotely:

```bash
# Interactive device-code login (opens verification URL + user code)
agent-undo login --server https://your-server.example.com

# Or authenticate directly with a scoped API key
agent-undo login --server https://your-server.example.com --api-key au_live_...

# Inspect active mode, server/database, org ID, and masked key prefix
agent-undo whoami

# Remove saved credentials from ~/.config/agent-undo/config.json
agent-undo logout
```

Credentials are written atomically with `0600` permissions in `~/.config/agent-undo/config.json` (honoring `$XDG_CONFIG_HOME`). Once logged in, pass `--local` to `proxy`, `runs`, `inspect`, or `rollback` to force local SQLite mode.

Backend resolution priority:

1. `--local` (forces local SQLite)
2. CLI flags (`--server` / `--api-key`)
3. Environment variables (`AGENT_UNDO_SERVER_URL` / `AGENT_UNDO_API_KEY`)
4. Saved credentials (`~/.config/agent-undo/config.json`)
5. Direct PostgreSQL (`JOURNAL_DATABASE_URL` / `DATABASE_URL`)
6. Default local SQLite (`~/.local/share/agent-undo/undo.db`)

## Self-Hosted PostgreSQL & API Gateway

Deploy the split 1-binary-per-database stack (`gateway` publishing `:8080`, plus private internal services `auth`, `policy`, `journal`, `notification`, and `postgres` on `127.0.0.1:5433:5432`) with one command:

```bash
curl -fsSL https://raw.githubusercontent.com/firstaxel/monitoring/main/scripts/install-server.sh | sh
```

The installer detects `docker` or `kiri`, generates cryptographic secrets into `.env` (`chmod 600`), stages `compose.yaml` and `scripts/init-dbs.sql`, starts the stack with optional profiles (`--with-platform` enabled by default for `nats`/`redis`/`mailpit`/`worker`, `--with-observability` for `jaeger`/`prometheus`/`grafana`, `--with-billing` for `billing`), and waits for `gateway /readyz`.

From a source checkout, you can also run Compose directly:

```bash
cp .env.example .env
# Populate JWT_SIGNING_KEY, ENCRYPTION_KEY, INTERNAL_AUTH_SECRET, etc.
# When running with --profile platform manually, also set:
#   NATS_URL=nats://nats:4222
#   REDIS_URL=redis://redis:6379
#   SMTP_HOST=mailpit
# (scripts/install-server.sh sets these automatically.)
docker compose --profile platform up -d --build
# or with kiri:
kiri compose --profile platform up -d --build
```

Internal services (`auth`, `policy`, `journal`, `notification`, `worker`, and optional `billing`) publish zero host ports; all external traffic enters through `gateway`.

### Manual database setup (without Compose)

```bash
make db       # start PostgreSQL only on localhost:5433
make migrate  # apply all domain database migrations
make dev      # run cmd/monitoring (legacy monolith)
```

### HTTP Endpoints

| Route | Description |
| --- | --- |
| `GET /livez` | Liveness: the process is serving requests |
| `GET /readyz` | Readiness: database/upstream dependencies answer a ping |

## Configuration

Environment variables are loaded from `.env` when present (process environment takes precedence). See [`.env.example`](.env.example) for the full template.

| Variable | Default | Description |
| --- | --- | --- |
| `AGENT_UNDO_DB_PATH` | `~/.local/share/agent-undo/undo.db` | Local SQLite path for `agent-undo` when PostgreSQL URLs and remote login are unset |
| `AGENT_UNDO_SERVER_URL` | none | Remote gateway base URL for `agent-undo` |
| `AGENT_UNDO_API_KEY` | none | Remote API key for `agent-undo` |
| `APP_PUBLIC_URL` | `http://localhost:3000` | Public web origin used for CLI device-code verification URLs |
| `DATABASE_URL` | none | Fallback PostgreSQL DSN for server and CLI |
| `AUTH_DATABASE_URL` | `DATABASE_URL` | Auth database PostgreSQL DSN |
| `POLICY_DATABASE_URL` | `DATABASE_URL` | Policy database PostgreSQL DSN |
| `JOURNAL_DATABASE_URL` | `DATABASE_URL` | Journal database PostgreSQL DSN |
| `NOTIFICATION_DATABASE_URL` | `DATABASE_URL` | Notification database PostgreSQL DSN |
| `BILLING_DATABASE_URL` | `DATABASE_URL` | Billing database PostgreSQL DSN (when `BILLING_ENABLED=true`) |
| `AUTO_MIGRATE` | `false` | Run embedded goose migrations on server startup |
| `POLICY_FILE` | none | Startup JSON policy file path |
| `TARGET_DATABASE_URL` | none | Optional PostgreSQL target DSN for the Postgres connector adapter |
| `DEFAULT_TENANT_ID` | `00000000-0000-0000-0000-000000000000` | Default tenant UUID for CLI and single-tenant runs |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
| `LOG_FORMAT` | `auto` | `auto`, `text`, `json` |
| `PORT` | `8080` | Public HTTP gateway port |

## Development

```bash
make format   # gofmt + goimports
make lint     # golangci-lint
make build    # compile all 9 binaries (gateway, auth, policy, journal, notification, billing, worker, agent-undo, monitoring)
make test     # run tests with -race
```

## License

[Apache License 2.0](LICENSE)
