#!/usr/bin/env bash
# Install the hardened systemd unit (`securechat.service`) and helper scripts on Linux.
# Defaults to --dry-run unless --apply is explicitly passed.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
UNIT_SRC="${SCRIPT_DIR}/securechat.service"
SECURECHAT_UID="${SECURECHAT_UID:-972}"
SECURECHAT_UVICORN="${SECURECHAT_UVICORN:-/opt/securechat/venv/bin/uvicorn}"
APPLY=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --apply) APPLY=1; shift ;;
    --dry-run) APPLY=0; shift ;;
    --uid) SECURECHAT_UID="$2"; shift 2 ;;
    --uvicorn) SECURECHAT_UVICORN="$2"; shift 2 ;;
    -h|--help)
      echo "Usage: $(basename "$0") [--dry-run | --apply] [--uid <uid>] [--uvicorn <path>]"
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

if [[ "${APPLY}" -eq 0 ]]; then
  echo "[dry-run] Would install ${UNIT_SRC} -> /etc/systemd/system/securechat.service"
  echo "[dry-run] Would install launcher helpers using uvicorn=${SECURECHAT_UVICORN}, uid=${SECURECHAT_UID}"
  exit 0
fi

if [[ "${EUID}" -ne 0 ]]; then
  echo "error: --apply requires root" >&2
  exit 1
fi

install -d -m 0750 -o root -g securechat /etc/securechat /var/lib/securechat /var/lib/securechat/release
install -d -m 0700 -o securechat -g securechat /var/lib/securechat/data

cat > /usr/local/sbin/securechat-verify-fence <<EOF
#!/usr/bin/env bash
set -euo pipefail
RULE_TEXT="\$(nft list table inet securechat_fence)"
grep -q "meta skuid ${SECURECHAT_UID} counter name \"sc_drop_other\" drop" <<< "\${RULE_TEXT}"
GOT="\$(printf '%s\n' "\${RULE_TEXT}" | sed -E 's/packets [0-9]+ bytes [0-9]+/packets 0 bytes 0/g' | sha256sum | awk '{print \$1}')"
WANT="\$(cat /etc/securechat/fence.sha256)"
[[ "\${GOT}" == "\${WANT}" ]] || { echo "fence hash mismatch" >&2; exit 1; }
EOF

cat > /usr/local/sbin/securechat-resolve-bind <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
IP="$(ip -4 -o addr show dev tailscale0 scope global | awk '{split($4,a,"/"); print a[1]; exit}')"
[[ -n "${IP}" ]] || { echo "tailscale0 IPv4 address not found" >&2; exit 1; }
umask 027
printf 'SECURECHAT_BIND_HOST=%s\n' "${IP}" > /run/securechat/bind.env.tmp
chown root:securechat /run/securechat/bind.env.tmp
chmod 0640 /run/securechat/bind.env.tmp
mv -f /run/securechat/bind.env.tmp /run/securechat/bind.env
EOF

cat > /usr/local/sbin/securechat-launch <<EOF
#!/usr/bin/env bash
set -euo pipefail
source /run/securechat/bind.env
[[ "\${SECURECHAT_BIND_HOST:-}" =~ ^100\.(6[4-9]|[7-9][0-9]|1[0-1][0-9]|12[0-7])\. ]] || {
  echo "refusing non-CGNAT bind host: \${SECURECHAT_BIND_HOST:-<empty>}" >&2
  exit 1
}
export SECURECHAT_SELF_IPS="\${SECURECHAT_SELF_IPS:+\${SECURECHAT_SELF_IPS},}\${SECURECHAT_BIND_HOST}"
PORT="\${SECURECHAT_PORT:-8787}"
TLS_ARGS=()
if [[ -n "\${SECURECHAT_TLS_CERT:-}" && -n "\${SECURECHAT_TLS_KEY:-}" ]]; then
  TLS_ARGS=(--ssl-certfile "\${SECURECHAT_TLS_CERT}" --ssl-keyfile "\${SECURECHAT_TLS_KEY}")
fi
exec "${SECURECHAT_UVICORN}" \
  --factory securechat_server.app:asgi_app \
  --host "\${SECURECHAT_BIND_HOST}" \
  --port "\${PORT}" \
  --no-server-header \
  --no-proxy-headers \
  "\${TLS_ARGS[@]}"
EOF

chmod 0755 /usr/local/sbin/securechat-verify-fence /usr/local/sbin/securechat-resolve-bind /usr/local/sbin/securechat-launch
install -m 0644 "${UNIT_SRC}" /etc/systemd/system/securechat.service
systemctl daemon-reload
echo "Installed securechat.service. Populate /etc/securechat/securechat.env and /etc/securechat/identity_map.json before starting."
