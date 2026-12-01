#!/usr/bin/env sh
set -eu

REPO="CasterWx/agenthelm-bridge"
BIN_NAME="agenthelm"

info()  { printf "\033[1;36m==>\033[0m %s\n" "$*"; }
ok()    { printf "\033[1;32m✓\033[0m %s\n" "$*"; }
warn()  { printf "\033[1;33m!\033[0m %s\n" "$*"; }
fatal() { printf "\033[1;31m✗\033[0m %s\n" "$*" >&2; exit 1; }

OS_RAW="$(uname -s)"
ARCH_RAW="$(uname -m)"

case "$OS_RAW" in
  Darwin) OS="darwin" ;;
  Linux)  OS="linux" ;;
  *)      fatal "Unsupported OS: $OS_RAW (AgentHelm Bridge supports macOS and Linux)" ;;
esac

case "$ARCH_RAW" in
  arm64|aarch64) ARCH="arm64" ;;
  x86_64|amd64)  ARCH="amd64" ;;
  *)             fatal "Unsupported CPU architecture: $ARCH_RAW (supported: arm64, amd64)" ;;
esac

command -v curl >/dev/null 2>&1 || fatal "curl is required to install AgentHelm."
command -v tar  >/dev/null 2>&1 || fatal "tar is required to install AgentHelm."

VERSION="${AGENTHELM_VERSION:-}"
if [ -z "$VERSION" ]; then
  info "Resolving latest AgentHelm Bridge release..."
  TAG="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" \
    | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
  [ -n "$TAG" ] || fatal "Could not determine latest release tag from GitHub."
else
  case "$VERSION" in
    v*) TAG="$VERSION" ;;
    *)  TAG="v$VERSION" ;;
  esac
fi

VER_NO_V="${TAG#v}"
ASSET="${BIN_NAME}_${VER_NO_V}_${OS}_${ARCH}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

info "Downloading ${ASSET} (${TAG})..."
curl -fsSL "${BASE_URL}/${ASSET}" -o "${TMP_DIR}/${ASSET}"
curl -fsSL "${BASE_URL}/checksums.txt" -o "${TMP_DIR}/checksums.txt"

EXPECTED_SHA="$(awk -v f="$ASSET" '$2 == f {print $1}' "${TMP_DIR}/checksums.txt" | head -n 1)"
if [ -n "$EXPECTED_SHA" ]; then
  if command -v shasum >/dev/null 2>&1; then
    ACTUAL_SHA="$(shasum -a 256 "${TMP_DIR}/${ASSET}" | awk '{print $1}')"
  elif command -v sha256sum >/dev/null 2>&1; then
    ACTUAL_SHA="$(sha256sum "${TMP_DIR}/${ASSET}" | awk '{print $1}')"
  else
    ACTUAL_SHA=""
  fi
  if [ -n "$ACTUAL_SHA" ] && [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
    fatal "SHA256 checksum mismatch for ${ASSET} (expected ${EXPECTED_SHA}, got ${ACTUAL_SHA})"
  fi
  ok "Verified SHA256 checksum"
fi

tar -xzf "${TMP_DIR}/${ASSET}" -C "$TMP_DIR"
[ -f "${TMP_DIR}/${BIN_NAME}" ] || fatal "Extracted archive did not contain ${BIN_NAME}"
chmod +x "${TMP_DIR}/${BIN_NAME}"

# Pick best writable install dir (prefers Homebrew bin on Apple Silicon, then /usr/local/bin, then ~/.local/bin)
INSTALL_DIR="${AGENTHELM_INSTALL_DIR:-}"
if [ -z "$INSTALL_DIR" ]; then
  if [ -d "/opt/homebrew/bin" ] && [ -w "/opt/homebrew/bin" ]; then
    INSTALL_DIR="/opt/homebrew/bin"
  elif [ -d "/usr/local/bin" ] && [ -w "/usr/local/bin" ]; then
    INSTALL_DIR="/usr/local/bin"
  else
    INSTALL_DIR="${HOME}/.local/bin"
    mkdir -p "$INSTALL_DIR"
  fi
fi

mv -f "${TMP_DIR}/${BIN_NAME}" "${INSTALL_DIR}/${BIN_NAME}"
ok "Installed ${BIN_NAME} ${TAG} to ${INSTALL_DIR}/${BIN_NAME}"

case ":$PATH:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    warn "${INSTALL_DIR} is not in your PATH yet. Add this to your shell profile:"
    printf "  export PATH=\"%s:\$PATH\"\n" "$INSTALL_DIR"
    ;;
esac

if [ "${AGENTHELM_NO_START:-0}" != "1" ]; then
  info "Starting AgentHelm background service & generating pairing QR..."
  "${INSTALL_DIR}/${BIN_NAME}" service install || true
  sleep 1
  "${INSTALL_DIR}/${BIN_NAME}" pair || true
else
  printf "\nNext steps:\n"
  printf "  %s service install\n" "${INSTALL_DIR}/${BIN_NAME}"
  printf "  %s pair\n" "${INSTALL_DIR}/${BIN_NAME}"
fi
