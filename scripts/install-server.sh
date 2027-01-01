#!/bin/sh
set -eu

REPO="firstaxel/monitoring"
VERSION="main"
STACK_DIR="./agent-undo-stack"
PORT="8080"
DOMAIN=""
IMAGE=""
WITH_PLATFORM=1
WITH_BILLING=0
WITH_OBSERVABILITY=0
NON_INTERACTIVE=0
FORCE=0
DRY_RUN=0
READY_TIMEOUT=120

usage() {
  cat <<'EOF'
Deploy a self-hosted agent-undo server stack (gateway + split domain services + PostgreSQL).

Usage:
  install-server.sh [options]

Options:
  --dir <path>            Target deployment directory (default: ./agent-undo-stack)
  --port <port>           Public gateway host port (default: 8080)
  --domain <origin>       Public origin URL for APP_PUBLIC_URL and CORS (default: http://localhost:<port>)
  --version <ref>         Git ref used when downloading compose.yaml and init-dbs.sql (default: main)
  --repo <owner/repo>     GitHub repository (default: firstaxel/monitoring)
  --image <ref>           Container image reference for AGENT_UNDO_IMAGE
  --with-platform         Enable platform profile (nats, redis, mailpit, worker) [default]
  --no-platform           Disable platform profile (in-memory bus/cache)
  --with-billing          Enable optional billing profile and BILLING_ENABLED=true
  --with-observability    Enable optional observability profile (jaeger, prometheus, grafana)
  --non-interactive       Do not prompt for bootstrap admin email/password
  --force                 Overwrite an existing .env file in --dir
  --dry-run               Print planned actions without writing files or starting containers
  -h, --help              Show this help message
EOF
}

err() {
  printf 'error: %s\n' "$1" >&2
  exit 1
}

warn() {
  printf 'warning: %s\n' "$1" >&2
}

info() {
  printf '%s\n' "$1"
}

require_arg() {
  if [ "$1" -lt 2 ]; then
    err "missing value for option $2"
  fi
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --dir)
      require_arg "$#" "$1"
      STACK_DIR="$2"
      shift 2
      ;;
    --dir=*)
      STACK_DIR="${1#--dir=}"
      shift
      ;;
    --port)
      require_arg "$#" "$1"
      PORT="$2"
      shift 2
      ;;
    --port=*)
      PORT="${1#--port=}"
      shift
      ;;
    --domain)
      require_arg "$#" "$1"
      DOMAIN="$2"
      shift 2
      ;;
    --domain=*)
      DOMAIN="${1#--domain=}"
      shift
      ;;
    --version)
      require_arg "$#" "$1"
      VERSION="$2"
      shift 2
      ;;
    --version=*)
      VERSION="${1#--version=}"
      shift
      ;;
    --repo)
      require_arg "$#" "$1"
      REPO="$2"
      shift 2
      ;;
    --repo=*)
      REPO="${1#--repo=}"
      shift
      ;;
    --image)
      require_arg "$#" "$1"
      IMAGE="$2"
      shift 2
      ;;
    --image=*)
      IMAGE="${1#--image=}"
      shift
      ;;
    --with-platform)
      WITH_PLATFORM=1
      shift
      ;;
    --no-platform)
      WITH_PLATFORM=0
      shift
      ;;
    --with-billing)
      WITH_BILLING=1
      shift
      ;;
    --with-observability)
      WITH_OBSERVABILITY=1
      shift
      ;;
    --non-interactive)
      NON_INTERACTIVE=1
      shift
      ;;
    --force)
      FORCE=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      err "unknown option: $1 (run with --help for usage)"
      ;;
  esac
done

if [ -z "$STACK_DIR" ]; then
  err "--dir must not be empty"
fi

case "$PORT" in
  ''|*[!0-9]*)
    err "--port must be a numeric TCP port (1-65535), got: ${PORT}"
    ;;
esac
if [ "$PORT" -lt 1 ] || [ "$PORT" -gt 65535 ]; then
  err "--port must be between 1 and 65535, got: ${PORT}"
fi

if [ -z "$DOMAIN" ]; then
  PUBLIC_URL="http://localhost:${PORT}"
  CORS_ORIGINS="http://localhost:${PORT},http://localhost:3000,http://localhost:5173"
  COOKIE_SECURE="false"
else
  PUBLIC_URL="${DOMAIN%/}"
  CORS_ORIGINS="${PUBLIC_URL}"
  case "$PUBLIC_URL" in
    https://*)
      COOKIE_SECURE="true"
      ;;
    http://*)
      COOKIE_SECURE="false"
      ;;
    *)
      err "--domain must start with http:// or https://, got: ${DOMAIN}"
      ;;
  esac
fi

detect_runtime() {
  if [ -n "${DOCKER:-}" ]; then
    if command -v "$DOCKER" >/dev/null 2>&1 && "$DOCKER" compose version >/dev/null 2>&1; then
      printf '%s\n' "$DOCKER"
      return 0
    fi
    return 1
  fi

  if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    printf '%s\n' "docker"
    return 0
  fi

  if command -v kiri >/dev/null 2>&1 && kiri compose version >/dev/null 2>&1; then
    printf '%s\n' "kiri"
    return 0
  fi

  return 1
}

RUNTIME=""
if RUNTIME="$(detect_runtime)"; then
  :
else
  if [ "$DRY_RUN" -eq 1 ]; then
    RUNTIME="docker"
    warn "neither docker nor kiri with compose support detected; showing docker in dry-run output"
  else
    err "docker or kiri with compose support is required (override binary with DOCKER=<cmd>)"
  fi
fi

gen_secret() {
  if command -v openssl >/dev/null 2>&1; then
    val="$(openssl rand -hex 32 | tr -d ' \n\r')"
  elif [ -r /dev/urandom ] && command -v od >/dev/null 2>&1; then
    val="$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n\r')"
  else
    err "openssl or /dev/urandom with od is required to generate cryptographic secrets"
  fi
  if [ "${#val}" -lt 64 ]; then
    err "generated secret was unexpectedly short"
  fi
  printf '%s' "$val"
}

quote_env() {
  val="$1"
  case "$val" in
    *"'"*|*" "*|*"#"*|*"$"*)
      escaped="$(printf '%s' "$val" | sed "s/'/'\\\\''/g")"
      printf "'%s'" "$escaped"
      ;;
    *)
      printf '%s' "$val"
      ;;
  esac
}

find_local_repo() {
  if [ -f "./compose.yaml" ] && [ -f "./scripts/init-dbs.sql" ]; then
    pwd
    return 0
  fi
  case "$0" in
    */*)
      script_dir="$(CDPATH='' cd "$(dirname "$0")" 2>/dev/null && pwd || true)"
      if [ -n "$script_dir" ] && [ -f "${script_dir}/../compose.yaml" ] && [ -f "${script_dir}/init-dbs.sql" ]; then
        CDPATH='' cd "${script_dir}/.." && pwd
        return 0
      fi
      ;;
  esac
  return 1
}

LOCAL_REPO=""
if LOCAL_REPO="$(find_local_repo)"; then
  STAGE_SOURCE="local checkout (${LOCAL_REPO})"
else
  STAGE_SOURCE="https://raw.githubusercontent.com/${REPO}/${VERSION}"
fi

PROFILES_DESC=""
if [ "$WITH_PLATFORM" -eq 1 ]; then
  PROFILES_DESC="${PROFILES_DESC} platform"
fi
if [ "$WITH_BILLING" -eq 1 ]; then
  PROFILES_DESC="${PROFILES_DESC} billing"
fi
if [ "$WITH_OBSERVABILITY" -eq 1 ]; then
  PROFILES_DESC="${PROFILES_DESC} observability"
fi
PROFILES_DESC="${PROFILES_DESC# }"
if [ -z "$PROFILES_DESC" ]; then
  PROFILES_DESC="(core only)"
fi

if [ "$WITH_PLATFORM" -eq 1 ]; then
  ENV_NATS_URL="nats://nats:4222"
  ENV_REDIS_URL="redis://redis:6379"
  ENV_SMTP_HOST="mailpit"
else
  ENV_NATS_URL=""
  ENV_REDIS_URL=""
  ENV_SMTP_HOST="localhost"
fi

if [ "$WITH_BILLING" -eq 1 ]; then
  ENV_BILLING_ENABLED="true"
else
  ENV_BILLING_ENABLED="false"
fi

if [ "$DRY_RUN" -eq 1 ]; then
  info "[dry-run] Runtime: ${RUNTIME} compose"
  info "[dry-run] Target directory: ${STACK_DIR}"
  info "[dry-run] Stage source: ${STAGE_SOURCE}"
  info "[dry-run] Profiles: ${PROFILES_DESC}"
  info "[dry-run] Gateway URL: http://localhost:${PORT}"
  info "[dry-run] Public URL / CORS: ${PUBLIC_URL} / ${CORS_ORIGINS}"
  info "[dry-run] Would stage compose.yaml and scripts/init-dbs.sql"
  if [ -f "${STACK_DIR}/.env" ] && [ "$FORCE" -eq 0 ]; then
    info "[dry-run] Existing ${STACK_DIR}/.env found; would preserve (use --force to overwrite)"
  else
    info "[dry-run] Would write ${STACK_DIR}/.env (mode 0600) with generated secrets:"
    info "  POSTGRES_PASSWORD, JWT_SIGNING_KEY, ENCRYPTION_KEY, INTERNAL_AUTH_SECRET, BOOTSTRAP_ADMIN_PASSWORD"
  fi
  if [ -n "$LOCAL_REPO" ]; then
    info "[dry-run] Would run: ${RUNTIME} compose -f ${LOCAL_REPO}/compose.yaml --env-file ${STACK_DIR}/.env [profiles] up -d --build"
  elif [ -f "${STACK_DIR}/Dockerfile" ]; then
    info "[dry-run] Would run: ${RUNTIME} compose -f ${STACK_DIR}/compose.yaml --env-file ${STACK_DIR}/.env [profiles] up -d --build"
  elif [ -n "$IMAGE" ]; then
    info "[dry-run] Would run: ${RUNTIME} compose -f ${STACK_DIR}/compose.yaml --env-file ${STACK_DIR}/.env [profiles] up -d (AGENT_UNDO_IMAGE=${IMAGE})"
  else
    info "[dry-run] Note: pass --image <ref> or run inside a repo checkout when building containers"
    info "[dry-run] Would run: ${RUNTIME} compose -f ${STACK_DIR}/compose.yaml --env-file ${STACK_DIR}/.env [profiles] up -d"
  fi
  info "[dry-run] Would poll http://127.0.0.1:${PORT}/readyz for up to ${READY_TIMEOUT}s"
  exit 0
fi

mkdir -p "${STACK_DIR}/scripts" || err "failed to create ${STACK_DIR}"
ABS_STACK_DIR="$(CDPATH='' cd "$STACK_DIR" && pwd)"

download_to() {
  url="$1"
  dest="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$url" -o "$dest"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$dest" "$url"
  else
    err "curl or wget is required to download ${url}"
  fi
}

stage_file() {
  rel_path="$1"
  dst="${ABS_STACK_DIR}/${rel_path}"
  if [ -n "$LOCAL_REPO" ]; then
    src="${LOCAL_REPO}/${rel_path}"
    if [ "$src" = "$dst" ]; then
      return 0
    fi
    cp "$src" "$dst" || err "failed to copy ${rel_path}"
  else
    url="https://raw.githubusercontent.com/${REPO}/${VERSION}/${rel_path}"
    tmp_dst="${dst}.tmp.$$"
    download_to "$url" "$tmp_dst" || { rm -f "$tmp_dst"; err "failed to download ${url}"; }
    mv -f "$tmp_dst" "$dst"
  fi
}

info "Staging compose.yaml and scripts/init-dbs.sql into ${ABS_STACK_DIR}..."
stage_file "compose.yaml"
stage_file "scripts/init-dbs.sql"

ENV_FILE="${ABS_STACK_DIR}/.env"
ADMIN_EMAIL="${BOOTSTRAP_ADMIN_EMAIL:-}"
ADMIN_PASSWORD="${BOOTSTRAP_ADMIN_PASSWORD:-}"

if [ -f "$ENV_FILE" ] && [ "$FORCE" -eq 0 ]; then
  info "Keeping existing ${ENV_FILE} (pass --force to regenerate)."
else
  if [ -z "$ADMIN_EMAIL" ]; then
    if [ "$NON_INTERACTIVE" -eq 0 ] && [ -r /dev/tty ]; then
      printf 'Bootstrap admin email [admin@agent-undo.local]: ' >/dev/tty
      IFS= read -r input_email </dev/tty || input_email=""
      ADMIN_EMAIL="${input_email:-admin@agent-undo.local}"
    else
      ADMIN_EMAIL="admin@agent-undo.local"
    fi
  fi

  if [ -z "$ADMIN_PASSWORD" ]; then
    if [ "$NON_INTERACTIVE" -eq 0 ] && [ -r /dev/tty ]; then
      printf 'Bootstrap admin password (leave blank to generate random): ' >/dev/tty
      stty -echo </dev/tty 2>/dev/null || true
      IFS= read -r input_pass </dev/tty || input_pass=""
      stty echo </dev/tty 2>/dev/null || true
      printf '\n' >/dev/tty
      ADMIN_PASSWORD="$input_pass"
    fi
    if [ -z "$ADMIN_PASSWORD" ]; then
      ADMIN_PASSWORD="$(gen_secret)"
    fi
  fi

  POSTGRES_PASSWORD="$(gen_secret)"
  JWT_SIGNING_KEY="$(gen_secret)"
  ENCRYPTION_KEY="$(gen_secret)"
  INTERNAL_AUTH_SECRET="$(gen_secret)"

  OLD_UMASK="$(umask)"
  umask 077
  TMP_ENV="${ENV_FILE}.tmp.$$"
  {
    printf '# Generated by install-server.sh\n'
    printf 'LOG_LEVEL=info\n'
    printf 'LOG_FORMAT=json\n'
    printf 'AUTO_MIGRATE=true\n'
    printf 'PORT=%s\n' "$PORT"
    printf 'APP_PUBLIC_URL=%s\n' "$(quote_env "$PUBLIC_URL")"
    printf 'CORS_ALLOWED_ORIGINS=%s\n' "$(quote_env "$CORS_ORIGINS")"
    printf 'AUTH_COOKIE_SECURE=%s\n' "$COOKIE_SECURE"
    printf 'AUTH_MODE=enforced\n'
    printf 'ALLOW_SIGNUP=false\n'
    printf 'POSTGRES_USER=postgres\n'
    printf 'POSTGRES_PASSWORD=%s\n' "$POSTGRES_PASSWORD"
    printf 'JWT_SIGNING_KEY=%s\n' "$JWT_SIGNING_KEY"
    printf 'ENCRYPTION_KEY=%s\n' "$ENCRYPTION_KEY"
    printf 'INTERNAL_AUTH_SECRET=%s\n' "$INTERNAL_AUTH_SECRET"
    printf 'BOOTSTRAP_ADMIN_EMAIL=%s\n' "$(quote_env "$ADMIN_EMAIL")"
    printf 'BOOTSTRAP_ADMIN_PASSWORD=%s\n' "$(quote_env "$ADMIN_PASSWORD")"
    printf 'BOOTSTRAP_ADMIN_ORG=Default\n'
    printf 'NATS_URL=%s\n' "$ENV_NATS_URL"
    printf 'REDIS_URL=%s\n' "$ENV_REDIS_URL"
    printf 'SMTP_HOST=%s\n' "$ENV_SMTP_HOST"
    printf 'SMTP_PORT=1025\n'
    printf 'BILLING_ENABLED=%s\n' "$ENV_BILLING_ENABLED"
    if [ -n "$IMAGE" ]; then
      printf 'AGENT_UNDO_IMAGE=%s\n' "$(quote_env "$IMAGE")"
    fi
  } >"$TMP_ENV"
  chmod 0600 "$TMP_ENV"
  mv -f "$TMP_ENV" "$ENV_FILE"
  umask "$OLD_UMASK"
  info "Wrote secrets and configuration to ${ENV_FILE} (mode 0600)."
fi

COMPOSE_FILE="${ABS_STACK_DIR}/compose.yaml"
if [ -n "$LOCAL_REPO" ]; then
  COMPOSE_FILE="${LOCAL_REPO}/compose.yaml"
fi

set -- compose -f "$COMPOSE_FILE" --env-file "$ENV_FILE"
if [ "$WITH_PLATFORM" -eq 1 ]; then
  set -- "$@" --profile platform
fi
if [ "$WITH_BILLING" -eq 1 ]; then
  set -- "$@" --profile billing
fi
if [ "$WITH_OBSERVABILITY" -eq 1 ]; then
  set -- "$@" --profile observability
fi
set -- "$@" up -d
if [ -n "$LOCAL_REPO" ] || [ -f "${ABS_STACK_DIR}/Dockerfile" ]; then
  set -- "$@" --build
elif [ -z "$IMAGE" ] && ! grep -q '^AGENT_UNDO_IMAGE=' "$ENV_FILE" 2>/dev/null; then
  warn "no Dockerfile in ${ABS_STACK_DIR} and AGENT_UNDO_IMAGE is unset; pass --image <ref> or run from a source checkout if compose cannot pull an image"
fi

info "Starting stack with ${RUNTIME} (profiles: ${PROFILES_DESC})..."
"$RUNTIME" "$@" || err "failed to start stack with ${RUNTIME} compose"

READY_URL="http://127.0.0.1:${PORT}/readyz"
info "Waiting for gateway readiness at ${READY_URL}..."
ELAPSED=0
READY=0
while [ "$ELAPSED" -lt "$READY_TIMEOUT" ]; do
  if command -v curl >/dev/null 2>&1; then
    if curl -fsS "$READY_URL" >/dev/null 2>&1; then
      READY=1
      break
    fi
  elif command -v wget >/dev/null 2>&1; then
    if wget -qO- "$READY_URL" >/dev/null 2>&1; then
      READY=1
      break
    fi
  fi
  sleep 2
  ELAPSED=$((ELAPSED + 2))
done

if [ "$READY" -ne 1 ]; then
  err "gateway did not become ready at ${READY_URL} within ${READY_TIMEOUT}s"
fi

DISPLAY_EMAIL="$ADMIN_EMAIL"
if [ -z "$DISPLAY_EMAIL" ] && [ -f "$ENV_FILE" ]; then
  DISPLAY_EMAIL="$(sed -n 's/^BOOTSTRAP_ADMIN_EMAIL=//p' "$ENV_FILE" | head -n 1)"
fi

cat <<EOF

agent-undo server is ready!

  Gateway URL:  http://localhost:${PORT}
  Admin Email:  ${DISPLAY_EMAIL:-<see BOOTSTRAP_ADMIN_EMAIL in .env>}
  Admin Secret: stored in ${ENV_FILE} (BOOTSTRAP_ADMIN_PASSWORD)

Log in with the CLI:
  agent-undo login --server http://localhost:${PORT}
EOF
