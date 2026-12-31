# monitoring

## Setup

**Prerequisites:**

- [Go 1.27+](https://go.dev/dl/). Development tools run through `go run` at pinned versions.
- [Docker](https://docs.docker.com/get-docker/) for the container and bundled database targets.

1. Wire your services and routes in `cmd/monitoring/main.go`
1. Add migrations with `make migrate-new name=<name>`, queries to `pkg/db/queries/`, then run `make generate`
1. Copy and configure your environment:

```bash
cp .env.example .env
```

## Running

Optionally start the bundled PostgreSQL on localhost:5432:

```bash
make db
```

Locally:

```bash
make dev
```

With Docker Compose:

```bash
make up     # build and start in the background
make watch  # or: hot reload on file changes
```

The entrypoint runs the HTTP server until it receives `SIGINT` or `SIGTERM`, then shuts down gracefully within `SHUTDOWN_TIMEOUT`.

## Project Structure

| Path              | Purpose                                                                |
| ----------------- | ---------------------------------------------------------------------- |
| `cmd/monitoring/` | entrypoint: config, dependencies, HTTP server                          |
| `pkg/apperr/`     | application error types and sentinels                                  |
| `pkg/cycle/`      | thread-safe round-robin file-backed line rotation                      |
| `pkg/db/`         | PostgreSQL pool, sqlc queries, transactions, advisory locks, pg errors |
| `pkg/env/`        | .env loader and struct-tag config parsing                              |
| `pkg/handler/`    | HTTP handlers, liveness and readiness probes                           |
| `pkg/log/`        | slog with tint/JSON output and request-scoped context values           |
| `pkg/middleware/` | request ID, request logging, panic recovery                            |
| `pkg/ptr/`        | nil-safe pointer helpers                                               |
| `pkg/respond/`    | strict JSON request decoding and response helpers                      |
| `pkg/retry/`      | exponential backoff with full jitter, `After` delays, and `DoValue`    |
| `pkg/service/`    | business logic behind consumer-defined interfaces                      |
| `pkg/state/`      | file-backed JSON state with locking and atomic saves                   |
| `pkg/worker/`     | bounded-concurrency primitives (fail-fast and continue-on-error)       |
| `Dockerfile`      | multi-stage: dev, builder (multi-arch), production (Alpine, non-root)  |
| `compose.yaml`    | app and PostgreSQL with docker compose watch                           |
| `Makefile`        | run `make` to list targets                                             |

## Development

| Command         | Description                           |
| --------------- | ------------------------------------- |
| `make dev`      | Run the application                   |
| `make build`    | Compile the binary to `bin/monitoring`  |
| `make lint`     | Static analysis via golangci-lint     |
| `make format`   | Format with gofmt and goimports       |
| `make fix`      | Modernize code via `go fix`           |
| `make test`     | Run tests with the race detector      |
| `make generate` | Run code generation (`sqlc generate`) |

### Database

| Command                        | Description                            |
| ------------------------------ | -------------------------------------- |
| `make db`                      | Start PostgreSQL only (localhost:5432) |
| `make db-down`                 | Stop PostgreSQL                        |
| `make migrate`                 | Apply migrations                       |
| `make migrate-down`            | Roll back the last migration           |
| `make migrate-new name=<name>` | Create a migration file                |

To use an external database, set `DATABASE_URL` in `.env`.

### Docker

| Command      | Description                         |
| ------------ | ----------------------------------- |
| `make up`    | Build and start the stack           |
| `make down`  | Stop the stack                      |
| `make watch` | Hot reload via docker compose watch |

### HTTP Endpoints

| Route              | Description                               |
| ------------------ | ----------------------------------------- |
| `GET /livez`       | Liveness: the process is serving requests |
| `GET /readyz`      | Readiness: the database answers a ping    |
| `GET /api/example` | Example handler backed by a sqlc query    |

### Releases

Pushing a `v*.*.*` tag runs the CI checks and publishes a GitHub Release with generated notes:

```bash
git tag v1.2.3
git push origin v1.2.3
```

## Configuration

Configured via environment variables, loaded from `.env` when present. Process environment variables take precedence.

| Variable           | Required | Default | Description                                                                   |
| ------------------ | -------- | ------- | ----------------------------------------------------------------------------- |
| `LOG_LEVEL`        | No       | `info`  | `debug`, `info`, `warn`, `error`                                              |
| `LOG_FORMAT`       | No       | `auto`  | `auto` (text on TTY, json otherwise), `text`, `json` |
| `DATABASE_URL`     | Yes      | none    | PostgreSQL connection string                         |
| `PORT`             | No       | `8080`  | HTTP server port                                     |
| `READ_TIMEOUT`     | No       | `10s`   | Server read timeout                                  |
| `WRITE_TIMEOUT`    | No       | `10s`   | Server write timeout                                 |
| `SHUTDOWN_TIMEOUT` | No       | `10s`   | Graceful shutdown deadline                           |

## License

[Elastic License 2.0](LICENSE)
