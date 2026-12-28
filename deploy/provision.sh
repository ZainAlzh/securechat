#!/usr/bin/env bash
# Write a host-local SecureChat identity_map.json from explicit Tailscale logins.
# Example:
#   sudo bash deploy/provision.sh \
#     --owner  alice=alice@example.invalid \
#     --member bob=bob@example.invalid \
#     --member carol=carol@example.invalid \
#     --out    /etc/securechat/identity_map.json
set -euo pipefail

OUT_PATH="/etc/securechat/identity_map.json"
DRY_RUN=0
OWNERS=()
MEMBERS=()

usage() {
  cat <<EOF
Usage: $(basename "$0") --owner <userId=login> [--member <userId=login> ...] [--out <path>] [--dry-run]
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --owner) OWNERS+=("$2"); shift 2 ;;
    --member) MEMBERS+=("$2"); shift 2 ;;
    --out) OUT_PATH="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ "${#OWNERS[@]}" -eq 0 || "${#MEMBERS[@]}" -eq 0 ]]; then
  echo "error: at least one --owner and one --member entry are required" >&2
  usage >&2
  exit 2
fi

JSON_CONTENT="$(python3 - "${OWNERS[@]}" "--" "${MEMBERS[@]}" <<'PY'
import json, sys

args = sys.argv[1:]
sep = args.index("--")
owners, members = args[:sep], args[sep + 1 :]
mapping = {}

def add_entries(items, role):
    for item in items:
        if "=" not in item:
            raise SystemExit(f"expected userId=login, got: {item!r}")
        uid, login = item.split("=", 1)
        uid, login = uid.strip(), login.strip()
        if not uid or not login or "|" in uid:
            raise SystemExit(f"invalid entry: {item!r}")
        if login in mapping:
            raise SystemExit(f"duplicate login: {login!r}")
        mapping[login] = {"userId": uid, "role": role}

add_entries(owners, "owner")
add_entries(members, "member")
print(json.dumps(mapping, indent=2, sort_keys=True))
PY
)"

if [[ "${DRY_RUN}" -eq 1 ]]; then
  printf '%s\n' "${JSON_CONTENT}"
  exit 0
fi

mkdir -p "$(dirname "${OUT_PATH}")"
TMP_PATH="${OUT_PATH}.tmp.$$"
umask 027
printf '%s\n' "${JSON_CONTENT}" > "${TMP_PATH}"
if getent group securechat >/dev/null 2>&1; then
  chown root:securechat "${TMP_PATH}"
  chmod 0640 "${TMP_PATH}"
else
  chmod 0600 "${TMP_PATH}"
fi
mv -f "${TMP_PATH}" "${OUT_PATH}"
echo "Wrote identity map to ${OUT_PATH}"
