# Repository guidance

## Core rules

- Read relevant existing files before editing.
- Preserve the toolchain in `go.mod`, the `pkg/` layout, and resource/error contracts.
- Do not hand-reformat or manually edit generated code under `pkg/db/sqlc/`.
- Never add, write, run, propose, or plan tests unless explicitly requested. Formatting and static analysis are separate from tests; inspect `Makefile` targets before running aggregate commands.
- Keep log messages lowercase except proper nouns and use typed `slog` attributes with `*Context` methods whenever a context is in scope.

## Architecture & package map

The entrypoint in `cmd/monitoring/main.go` loads config, initializes logging and PostgreSQL, and runs the HTTP server with graceful shutdown on `SIGINT`/`SIGTERM`.

Reuse the existing packages under `pkg/` instead of introducing third-party libraries or duplicating utilities:

- **Core:** `pkg/env` (`.env` + struct-tag config), `pkg/log` (`slog` + `tint`/JSON + context propagation), `pkg/db` (`pgxpool` + `sqlc` + transactions + advisory locks + PG error helpers).
- **HTTP server:** `pkg/middleware` (`RequestID`, `Logger`, `Recover`), `pkg/handler` (HTTP handlers + `/livez`, `/readyz`), `pkg/service` (business logic), `pkg/respond` (strict JSON decode/encode), `pkg/apperr` (sentinel & HTTP-mapped errors).
- **Toolkit (use when applicable):** `pkg/worker` (bounded concurrency: fail-fast `Run`/`Map` and continue-on-error `Collect`), `pkg/retry` (exponential backoff with full jitter + `After` + `DoValue`), `pkg/cycle` (thread-safe round-robin file line rotator), `pkg/state` (locked, crash-safe JSON file persistence), `pkg/ptr` (nil-safe pointer helpers).

## Coding & linter conventions

Code must pass `make format` and `make lint` (`.golangci.yml`):

- **Logging (`sloglint`):**
  - Always use typed attributes (`slog.String`, `slog.Int`, `slog.Any`, etc.) — never bare key-value pairs.
  - Always use `*Context` methods (`slog.InfoContext`, `slog.WarnContext`, `slog.ErrorContext`, `slog.LogAttrs`) whenever a `context.Context` is in scope so `request_id` and `idempotency_key` propagate.
  - Use `snake_case` attribute keys and lowercase log messages (except proper nouns).
- **Errors (`errorlint`, `nilerr`):**
  - Wrap errors with `%w` and inspect them with `errors.Is`, `errors.As`, or Go's generic `errors.AsType[T](err)`.
  - Never swallow a non-nil error by returning `nil` unless intentional and clear.
- **Imports (`goimports`):**
  - Group imports as: standard library, third-party packages, local (`github.com/firstaxel/monitoring/...`).
- **Docs & idioms (`revive`, `gocritic`, `misspell`):**
  - Add doc comments to exported packages, types, functions, and methods.
  - Use modern Go idioms already present in the codebase (`errors.AsType`, `new(expr)` for pointer literals, `strings.SplitSeq`, `range N`).

## Layer contracts

### Configuration (`pkg/env`)
- Define environment fields on `Config` in `cmd/monitoring/main.go` using `env:"VAR_NAME"`, `env:"VAR_NAME,required"`, or `env:"VAR_NAME,default=value"`.
- Keep `.env.example` updated whenever adding, renaming, or removing environment variables.

### Database (`pkg/db`)
- Schema changes go in `pkg/db/migrations/` via `make migrate-new name=<name>`.
- SQL queries go in `pkg/db/queries/`. Regenerate `pkg/db/sqlc/` with `make generate` (`sqlc generate`).
- Nullable columns map to `github.com/aarondl/null/v9` (see `pkg/db/sqlc.yaml`); run `go mod tidy` after generating the first nullable column.
- Use `db.InTx(ctx, func(q sqlc.Querier) error)` for multi-statement transactions; use `db.Begin` only when a transaction must span call sites.
- Use `db.TryAdvisoryLock(ctx, key)` to coordinate exclusive background work across instances, and always call `unlock()` when `locked` is true.
- Classify database errors with `db.IsNotFound`, `db.IsUniqueViolation`, and `db.IsForeignKeyViolation` in the service layer, translating them to `apperr` errors.

### HTTP server (`pkg/handler`, `pkg/service`, `pkg/respond`, `pkg/apperr`, `pkg/middleware`)
- Follow dependency inversion: `handler` defines its `Service` interface, `service` defines its `Repository` interface, and `cmd/monitoring/main.go` wires concrete implementations.
- Preserve middleware order in `routes()`: `middleware.RequestID` -> `middleware.Logger` -> `middleware.Recover`.
- Decode JSON request bodies with `respond.Decode[T](w, r)` or `respond.DecodeLimit[T](w, r, maxBytes)` (enforces size limits, rejects unknown fields and trailing data).
- Write responses with `respond.JSON`, `respond.NoContent`, or `respond.Error`.
- Return `apperr.ErrNotFound`, `apperr.ErrUnauthorized`, `apperr.ErrConflict`, `apperr.ErrValidation`, or `*apperr.Error` from services so `handler.writeError` maps them consistently to HTTP status codes.

### Concurrency & resilience (`pkg/worker`, `pkg/retry`, `pkg/cycle`, `pkg/state`)
- Use `worker.Collect` / `worker.CollectIter` when individual item failures should not cancel sibling work; use `worker.Run` / `worker.Map` for fail-fast batches. Ensure every worker callback respects `ctx`.
- Use `retry.Do` / `retry.DoValue` only for operations safe to repeat; always supply `retry.WithRetryIf` to avoid retrying permanent/4xx errors, and wrap `Retry-After` delays with `retry.After(err, d)`.
- Use `cycle.File` for file-backed round-robin rotation (e.g. proxy or target lists).
- Use `state.File[T]` for crash-safe, cross-process-locked JSON files; always `defer f.Close()`.

## Verification commands

After editing Go code, run only the relevant non-test checks:

- `make generate` — after changing `pkg/db/migrations/` or `pkg/db/queries/`
- `make format` — format with `gofmt` and `goimports`
- `make lint` — run `golangci-lint`
- `make build` — verify the binary compiles cleanly
