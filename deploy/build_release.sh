#!/usr/bin/env bash
# Build and Ed25519-sign the SecureChat browser client bundle (Linux & macOS).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
DIST_DIR="${REPO_ROOT}/client/dist"
KEY_PATH=""
PUBKEY_PATH=""
VERSION="${SECURECHAT_VERSION:-dev}"
BUILD=1
PYTHON="${SECURECHAT_PYTHON:-python3}"

usage() {
  cat <<EOF
Usage: $(basename "$0") --key <ed25519-priv.pem> [--pubkey <pub.pem>] [--version <ver>] [--no-build] [--dist <dir>]
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --key) KEY_PATH="$2"; shift 2 ;;
    --pubkey) PUBKEY_PATH="$2"; shift 2 ;;
    --version) VERSION="$2"; shift 2 ;;
    --dist) DIST_DIR="$2"; shift 2 ;;
    --no-build) BUILD=0; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ -z "${KEY_PATH}" ]]; then
  echo "error: --key <ed25519-private-key.pem> is required" >&2
  exit 2
fi

if [[ "${BUILD}" -eq 1 ]]; then
  (cd "${REPO_ROOT}/client" && npm run build)
fi

EXTRA_ARGS=()
if [[ -n "${PUBKEY_PATH}" ]]; then
  EXTRA_ARGS=(--pubkey "${PUBKEY_PATH}")
fi

PYTHONPATH="${REPO_ROOT}/server" "${PYTHON}" -m securechat_server.cli sign-release \
  --dist "${DIST_DIR}" \
  --key "${KEY_PATH}" \
  --version "${VERSION}" \
  "${EXTRA_ARGS[@]}"
