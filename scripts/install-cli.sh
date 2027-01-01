#!/bin/sh
set -eu

REPO="firstaxel/monitoring"
VERSION="latest"
INSTALL_DIR=""
DRY_RUN=0

usage() {
  cat <<'EOF'
Install the agent-undo CLI from GitHub Releases with SHA-256 verification.

Usage:
  install-cli.sh [options]

Options:
  --version <vX.Y.Z|latest>  Release tag to install (default: latest)
  --install-dir <dir>        Destination directory (default: /usr/local/bin if root, else $HOME/.local/bin)
  --repo <owner/repo>        GitHub repository (default: firstaxel/monitoring)
  --dry-run                  Print planned actions without downloading or installing
  -h, --help                 Show this help message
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
    --version)
      require_arg "$#" "$1"
      VERSION="$2"
      shift 2
      ;;
    --version=*)
      VERSION="${1#--version=}"
      shift
      ;;
    --install-dir)
      require_arg "$#" "$1"
      INSTALL_DIR="$2"
      shift 2
      ;;
    --install-dir=*)
      INSTALL_DIR="${1#--install-dir=}"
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

if [ -z "$REPO" ]; then
  err "--repo must not be empty"
fi

if [ -z "$VERSION" ]; then
  err "--version must not be empty"
fi

if [ -z "$INSTALL_DIR" ]; then
  if [ "$(id -u)" -eq 0 ]; then
    INSTALL_DIR="/usr/local/bin"
  else
    if [ -z "${HOME:-}" ]; then
      err "HOME is unset; pass --install-dir <dir>"
    fi
    INSTALL_DIR="${HOME}/.local/bin"
  fi
fi

RAW_OS="$(uname -s)"
case "$RAW_OS" in
  Linux|linux)
    OS="linux"
    ;;
  Darwin|darwin)
    OS="darwin"
    ;;
  *)
    err "unsupported operating system: ${RAW_OS} (supported: linux, darwin)"
    ;;
esac

RAW_ARCH="$(uname -m)"
case "$RAW_ARCH" in
  x86_64|amd64)
    ARCH="amd64"
    ;;
  aarch64|arm64)
    ARCH="arm64"
    ;;
  *)
    err "unsupported CPU architecture: ${RAW_ARCH} (supported: amd64, arm64)"
    ;;
esac

if command -v curl >/dev/null 2>&1; then
  DOWNLOADER="curl"
elif command -v wget >/dev/null 2>&1; then
  DOWNLOADER="wget"
else
  err "curl or wget is required"
fi

if command -v sha256sum >/dev/null 2>&1; then
  SHA_TOOL="sha256sum"
elif command -v shasum >/dev/null 2>&1; then
  SHA_TOOL="shasum"
else
  if [ "$DRY_RUN" -eq 0 ]; then
    err "sha256sum or shasum is required to verify release checksums"
  fi
  SHA_TOOL="sha256sum"
fi

fetch_to_stdout() {
  url="$1"
  if [ "$DOWNLOADER" = "curl" ]; then
    curl -fsSL "$url"
  else
    wget -qO- "$url"
  fi
}

download_file() {
  url="$1"
  dest="$2"
  if [ "$DOWNLOADER" = "curl" ]; then
    curl -fsSL "$url" -o "$dest"
  else
    wget -qO "$dest" "$url"
  fi
}

compute_sha256() {
  file="$1"
  if [ "$SHA_TOOL" = "sha256sum" ]; then
    sha256sum "$file" | awk '{ print $1 }'
  else
    shasum -a 256 "$file" | awk '{ print $1 }'
  fi
}

if [ "$VERSION" = "latest" ]; then
  API_URL="https://api.github.com/repos/${REPO}/releases/latest"
  if [ "$DRY_RUN" -eq 1 ]; then
    info "[dry-run] Would resolve latest tag from ${API_URL}"
    info "[dry-run] Detected target: ${OS}/${ARCH}"
    info "[dry-run] Archive pattern: agent-undo_<version>_${OS}_${ARCH}.tar.gz"
    info "[dry-run] Would verify SHA-256 against checksums.txt using ${SHA_TOOL}"
    info "[dry-run] Would install agent-undo to ${INSTALL_DIR}/agent-undo (mode 0755)"
    exit 0
  fi
  RELEASE_JSON="$(fetch_to_stdout "$API_URL")" || err "failed to fetch latest release metadata from ${API_URL}"
  TAG="$(printf '%s\n' "$RELEASE_JSON" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
  if [ -z "$TAG" ]; then
    err "could not determine latest release tag from ${API_URL}"
  fi
else
  TAG="$VERSION"
fi

VER_NO_V="${TAG#v}"
ARCHIVE="agent-undo_${VER_NO_V}_${OS}_${ARCH}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
ARCHIVE_URL="${BASE_URL}/${ARCHIVE}"
CHECKSUMS_URL="${BASE_URL}/checksums.txt"

if [ "$DRY_RUN" -eq 1 ]; then
  info "[dry-run] Target: ${OS}/${ARCH}"
  info "[dry-run] Version: ${TAG}"
  info "[dry-run] Would download: ${ARCHIVE_URL}"
  info "[dry-run] Would download: ${CHECKSUMS_URL}"
  info "[dry-run] Would verify SHA-256 checksum using ${SHA_TOOL}"
  info "[dry-run] Would install agent-undo to ${INSTALL_DIR}/agent-undo (mode 0755)"
  exit 0
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
trap 'rm -rf "$TMP_DIR"; trap - EXIT HUP INT TERM; exit 129' HUP
trap 'rm -rf "$TMP_DIR"; trap - EXIT HUP INT TERM; exit 130' INT
trap 'rm -rf "$TMP_DIR"; trap - EXIT HUP INT TERM; exit 143' TERM

ARCHIVE_PATH="${TMP_DIR}/${ARCHIVE}"
CHECKSUMS_PATH="${TMP_DIR}/checksums.txt"
EXTRACT_DIR="${TMP_DIR}/extract"
mkdir -p "$EXTRACT_DIR"

info "Downloading ${ARCHIVE} (${TAG})..."
download_file "$ARCHIVE_URL" "$ARCHIVE_PATH" || err "failed to download ${ARCHIVE_URL}"
download_file "$CHECKSUMS_URL" "$CHECKSUMS_PATH" || err "failed to download ${CHECKSUMS_URL}"

EXPECTED_SHA="$(awk -v file="$ARCHIVE" '$2 == file || $2 == "*" file { print $1; exit }' "$CHECKSUMS_PATH")"
if [ -z "$EXPECTED_SHA" ]; then
  err "checksum entry not found for ${ARCHIVE} in checksums.txt"
fi

ACTUAL_SHA="$(compute_sha256 "$ARCHIVE_PATH")"
if [ -z "$ACTUAL_SHA" ]; then
  err "failed to compute SHA-256 checksum for ${ARCHIVE}"
fi

if [ "$EXPECTED_SHA" != "$ACTUAL_SHA" ]; then
  err "SHA-256 mismatch for ${ARCHIVE}: expected ${EXPECTED_SHA}, got ${ACTUAL_SHA}"
fi

info "Verified SHA-256 checksum for ${ARCHIVE}."

tar -xzf "$ARCHIVE_PATH" -C "$EXTRACT_DIR" || err "failed to extract ${ARCHIVE}"
if [ ! -f "${EXTRACT_DIR}/agent-undo" ]; then
  err "extracted archive does not contain agent-undo binary"
fi

mkdir -p "$INSTALL_DIR" || err "failed to create install directory ${INSTALL_DIR}"
TMP_BIN="${INSTALL_DIR}/.agent-undo.tmp.$$"
cp "${EXTRACT_DIR}/agent-undo" "$TMP_BIN" || err "failed to copy binary to ${INSTALL_DIR}"
chmod 0755 "$TMP_BIN" || { rm -f "$TMP_BIN"; err "failed to set permissions on ${TMP_BIN}"; }
mv -f "$TMP_BIN" "${INSTALL_DIR}/agent-undo" || { rm -f "$TMP_BIN"; err "failed to move binary into ${INSTALL_DIR}/agent-undo"; }

info "Installed agent-undo to ${INSTALL_DIR}/agent-undo."

case ":${PATH:-}:" in
  *":${INSTALL_DIR}:"*)
    ;;
  *)
    warn "${INSTALL_DIR} is not in your PATH. Add it with:"
    warn "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac

cat <<'EOF'

Quickstart:
  # Local zero-server mode (embedded SQLite):
  agent-undo init

  # Connect to a cloud or self-hosted server:
  agent-undo login --server https://your-server.example.com
EOF
