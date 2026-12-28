#!/usr/bin/env bash
# Verify a signed SecureChat client release bundle against a pinned Ed25519 public key.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
DIST_DIR="${REPO_ROOT}/client/dist"
PUBKEY_PATH=""
PYTHON="${SECURECHAT_PYTHON:-python3}"

usage() {
  cat <<EOF
Usage: $(basename "$0") --pubkey <ed25519-pub.pem> [--dist <dir>]
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --pubkey) PUBKEY_PATH="$2"; shift 2 ;;
    --dist) DIST_DIR="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ -z "${PUBKEY_PATH}" ]]; then
  echo "error: --pubkey <ed25519-public-key.pem> is required" >&2
  exit 2
fi

PYTHONPATH="${REPO_ROOT}/server" "${PYTHON}" -m securechat_server.cli verify-release \
  --dist "${DIST_DIR}" \
  --pubkey "${PUBKEY_PATH}"
