#!/usr/bin/env bash
# Static and live verification for the SecureChat nftables egress fence.
#   bash deploy/test_isolation.sh --self-check   # validates static ruleset & systemd unit (no root)
#   sudo bash deploy/test_isolation.sh --live    # tests live counter increments under uid securechat
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NFT_FILE="${SCRIPT_DIR}/securechat-egress.nft"
UNIT_FILE="${SCRIPT_DIR}/securechat.service"
MODE="${1:---self-check}"

self_check() {
  grep -q 'table inet securechat_fence' "${NFT_FILE}"
  grep -q 'ct state established,related ct direction reply accept' "${NFT_FILE}"
  grep -q 'counter name sc_drop_v4_tcp drop' "${NFT_FILE}"
  grep -q 'counter name sc_drop_v6_tcp drop' "${NFT_FILE}"
  grep -q 'counter name sc_drop_udp drop' "${NFT_FILE}"
  grep -q 'counter name sc_drop_other drop' "${NFT_FILE}"
  if grep -qE 'oif "lo".*accept' "${NFT_FILE}"; then
    echo "FAIL: loopback TCP egress allow must not exist in default-deny fence" >&2
    exit 1
  fi
  grep -q 'Requires=securechat-egress.service' "${UNIT_FILE}"
  grep -q 'ExecStartPre=+/usr/local/sbin/securechat-verify-fence' "${UNIT_FILE}"
  grep -q 'ProtectSystem=strict' "${UNIT_FILE}"
  grep -q '^ReadWritePaths=/var/lib/securechat/data$' "${UNIT_FILE}"
  grep -q 'chown root:securechat /run/securechat/bind.env.tmp' "${SCRIPT_DIR}/install_service.sh"
  grep -q 'export SECURECHAT_SELF_IPS=' "${SCRIPT_DIR}/install_service.sh"
  echo "PASS: static egress fence and systemd isolation checks succeeded"
}

live_check() {
  if [[ "${EUID}" -ne 0 ]]; then
    echo "error: --live requires root" >&2
    exit 1
  fi
  local before after
  before="$(nft list counter inet securechat_fence sc_drop_v4_tcp | awk '/packets/{print $2}')"
  if su -s /bin/sh securechat -c "python3 -c 'import socket; s=socket.create_connection((\"127.0.0.1\", 9), timeout=1)'" 2>/dev/null; then
    echo "FAIL: outbound loopback TCP unexpectedly succeeded under uid securechat" >&2
    exit 1
  fi
  after="$(nft list counter inet securechat_fence sc_drop_v4_tcp | awk '/packets/{print $2}')"
  if [[ "${after}" -le "${before}" ]]; then
    echo "FAIL: sc_drop_v4_tcp counter did not increment (${before} -> ${after})" >&2
    exit 1
  fi
  echo "PASS: live egress deny confirmed (sc_drop_v4_tcp packets: ${before} -> ${after})"
}

case "${MODE}" in
  --self-check) self_check ;;
  --live) live_check ;;
  *) echo "Usage: $(basename "$0") [--self-check | --live]" >&2; exit 2 ;;
esac
