#!/usr/bin/env bash
# Install the SecureChat uid (972) and nftables default-deny egress fence on Linux.
# Defaults to --dry-run unless --apply is explicitly passed.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NFT_TEMPLATE="${SCRIPT_DIR}/securechat-egress.nft"
SECURECHAT_UID="${SECURECHAT_UID:-972}"
APPLY=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --apply) APPLY=1; shift ;;
    --dry-run) APPLY=0; shift ;;
    --uid) SECURECHAT_UID="$2"; shift 2 ;;
    -h|--help)
      echo "Usage: $(basename "$0") [--dry-run | --apply] [--uid <numeric-uid>]"
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

RENDERED="$(sed "s/@SECURECHAT_UID@/${SECURECHAT_UID}/g" "${NFT_TEMPLATE}")"

if [[ "${APPLY}" -eq 0 ]]; then
  echo "[dry-run] Would install sysusers.d for uid ${SECURECHAT_UID} and load:"
  printf '%s\n' "${RENDERED}"
  exit 0
fi

if [[ "${EUID}" -ne 0 ]]; then
  echo "error: --apply requires root" >&2
  exit 1
fi

install -d -m 0755 /etc/sysusers.d /etc/securechat /etc/nftables.d
cat > /etc/sysusers.d/securechat.conf <<EOF
u securechat ${SECURECHAT_UID} "SecureChat blind relay" /var/lib/securechat /usr/sbin/nologin
EOF
systemd-sysusers /etc/sysusers.d/securechat.conf

printf '%s\n' "${RENDERED}" > /etc/nftables.d/securechat-egress.nft
chmod 0644 /etc/nftables.d/securechat-egress.nft
nft -c -f /etc/nftables.d/securechat-egress.nft
nft -f /etc/nftables.d/securechat-egress.nft

nft list table inet securechat_fence | sed -E 's/packets [0-9]+ bytes [0-9]+/packets 0 bytes 0/g' | sha256sum | awk '{print $1}' > /etc/securechat/fence.sha256
chmod 0644 /etc/securechat/fence.sha256

cat > /etc/systemd/system/securechat-egress.service <<'EOF'
[Unit]
Description=SecureChat nftables default-deny egress fence
Before=securechat.service
After=nftables.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/nftables.d/securechat-egress.nft
ExecStop=/usr/sbin/nft delete table inet securechat_fence

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now securechat-egress.service
echo "Installed and verified securechat-egress.service (uid ${SECURECHAT_UID})"
