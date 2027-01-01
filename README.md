# agent-undo

A fail-closed MCP (Model Context Protocol) tool-call firewall, pre-state snapshotter, and deterministic rollback engine for AI agents.

Run `agent-undo` locally with zero external dependencies using its embedded pure-Go SQLite journal (`~/.local/share/agent-undo/undo.db`), or self-host the `monitoring` API server with PostgreSQL.

## 60-Second Local Quickstart (SQLite, Zero Server)

### 1. Build or install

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

## Self-Hosted PostgreSQL & API Server

For multi-instance deployments or remote Connect/HTTP journal & policy management, run the `monitoring` server backed by PostgreSQL:

```bash
cp .env.example .env
# Start PostgreSQL + server with embedded auto-migrations enabled
AUTO_MIGRATE=true docker compose up -d --build
# or with kiri:
AUTO_MIGRATE=true kiri compose up -d --build
```

When `DATABASE_URL` / `JOURNAL_DATABASE_URL` (and `POLICY_DATABASE_URL` for `proxy`) are set, `agent-undo` automatically connects to PostgreSQL unless `--db <path>` is explicitly passed.

### Manual database setup (without Compose)

```bash
make db       # start PostgreSQL on localhost:5433
make migrate  # apply policy_db and journal_db migrations
make dev      # run cmd/monitoring
```

### HTTP Endpoints

| Route | Description |
| --- | --- |
| `GET /livez` | Liveness: the process is serving requests |
| `GET /readyz` | Readiness: policy and journal databases answer a ping |

## Configuration

Environment variables are loaded from `.env` when present (process environment takes precedence). See [`.env.example`](.env.example) for the full template.

| Variable | Default | Description |
| --- | --- | --- |
| `AGENT_UNDO_DB_PATH` | `~/.local/share/agent-undo/undo.db` | Local SQLite path for `agent-undo` when PostgreSQL URLs are unset |
| `DATABASE_URL` | none | Fallback PostgreSQL DSN for server and CLI |
| `POLICY_DATABASE_URL` | `DATABASE_URL` | Policy database PostgreSQL DSN |
| `JOURNAL_DATABASE_URL` | `DATABASE_URL` | Journal database PostgreSQL DSN |
| `AUTO_MIGRATE` | `false` | Run embedded goose migrations on server startup |
| `POLICY_FILE` | none | Startup JSON policy file path |
| `TARGET_DATABASE_URL` | none | Optional PostgreSQL target DSN for the Postgres connector adapter |
| `DEFAULT_TENANT_ID` | `00000000-0000-0000-0000-000000000000` | Default tenant UUID for CLI and single-tenant runs |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
| `LOG_FORMAT` | `auto` | `auto`, `text`, `json` |
| `PORT` | `8080` | HTTP server port |

## Development

```bash
make format   # gofmt + goimports
make lint     # golangci-lint
make build    # compile bin/monitoring and bin/agent-undo
make test     # run tests with -race
```

## License

[Apache License 2.0](LICENSE)
