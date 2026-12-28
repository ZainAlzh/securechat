"""Runtime configuration for the SecureChat server.

Loaded entirely from the process environment. The identity map (tailnet login ->
account) is a HOST-LOCAL secret file that is never committed to the repo; we only
record its path here and load it on demand if the path is set and the file exists.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path

# Sane defaults for the things that are safe to have defaults for.
DEFAULT_DATA_DIR = "./data"
DEFAULT_PORT = 8787


# --- Blob-policy defaults (Task 2.6 / amendment B10) --------------------------
# Mirror the constants in `blobs.py` so config is the single place the deploy layer
# tunes the policy. The per-blob cap default is the spec §5.4 value (25 MB); the
# quota / global cap / unreferenced-draft TTL defaults are generous-but-bounded.
DEFAULT_MAX_BLOB_BYTES = 25 * 1024 * 1024            # 25 MB per blob (spec §5.4)
DEFAULT_PER_USER_QUOTA_BYTES = 1 * 1024 * 1024 * 1024  # 1 GiB / user
DEFAULT_GLOBAL_CAP_BYTES = 4 * 1024 * 1024 * 1024      # 4 GiB total
DEFAULT_UNREFERENCED_TTL_S = 24 * 3600                  # 24h draft TTL

# --- Client-release serving defaults (amendment B5) ---------------------------
# Production MUST pin SECURECHAT_RELEASE_PUBKEY to an absolute, host-local,
# read-only Ed25519 SubjectPublicKeyInfo PEM whenever SECURECHAT_CLIENT_DIST is
# set. No personal or production public key is committed to this repository.
DEFAULT_RELEASE_PUBKEY: Path | None = None

# --- Request hardening defaults (Task 2.8 / amendment B11) --------------------
# A hard cap on a NON-blob request body. It is set comfortably above the largest
# legitimate JSON envelope (a few sealed ciphertext copies) but small enough to
# reject an abusive body before a route runs. The multipart blob upload is capped
# SEPARATELY by `max_blob_bytes` (the streamed cap in blobs.py), so the body-size
# middleware deliberately EXEMPTS the blob route to avoid double-capping it.
DEFAULT_MAX_REQUEST_BYTES = 256 * 1024  # 256 KiB for non-blob requests


@dataclass(frozen=True)
class Config:
    """Typed view of the server's runtime configuration."""

    data_dir: Path
    port: int
    # Path to the host-local JSON file mapping tailnet logins -> {userId, role}.
    # None when SECURECHAT_IDENTITY_MAP is unset. The file itself is never committed.
    identity_map_path: Path | None
    # Exact same-origin value enforced by the origin guard (Task 2.4 / spec H5).
    expected_origin: str
    # Host names TrustedHostMiddleware accepts (Task 2.8 / B11). Defaults to the
    # host parsed from `expected_origin` plus localhost; never a wildcard.
    allowed_hosts: tuple[str, ...] = ()
    # The server's OWN tailnet address(es) — the C2 self-impersonation guard (spec
    # §15·C2). A request whose SOURCE IP is one of these is REJECTED before whois:
    # otherwise a process ON the server box hitting the app at the server's own
    # tailnet IP would `tailscale whois`-resolve to the OWNER identity. Derived in
    # load_config() from the IP-valued `allowed_hosts` (the addresses the service is
    # reached at = its own) plus an explicit SECURECHAT_SELF_IPS override. Loopback +
    # RFC1918 are rejected unconditionally in identity_auth, so this only needs to
    # carry the tailnet (CGNAT) self-IP. Only VALID IPs are kept (a malformed entry is
    # dropped, never passed to the auth path where it would fail every request).
    self_ips: tuple[str, ...] = ()
    # Blob-policy knobs (Task 2.6 / B10) — passed into `build_blobs_router` by the
    # app factory so the "policy lives in config" requirement is fully met.
    max_blob_bytes: int = DEFAULT_MAX_BLOB_BYTES
    per_user_quota_bytes: int = DEFAULT_PER_USER_QUOTA_BYTES
    global_cap_bytes: int = DEFAULT_GLOBAL_CAP_BYTES
    unreferenced_ttl_s: int = DEFAULT_UNREFERENCED_TTL_S
    # Hard cap on a non-blob request body (Task 2.8 / B11). The blob route is
    # capped separately by `max_blob_bytes`.
    max_request_bytes: int = DEFAULT_MAX_REQUEST_BYTES
    # Path to the built + SIGNED client release dir (amendment B5). When set, the
    # server serves the client bundle SAME-ORIGIN, but ONLY after verifying the
    # detached Ed25519 signature + every asset hash against the pinned public key.
    # When None, the server serves no client bundle (API-only — unchanged behavior).
    client_dist: Path | None = None
    # Path to the PINNED Ed25519 release public key (SubjectPublicKeyInfo PEM). The
    # trust root for B5 verify-before-serve. Must be explicitly set whenever
    # `client_dist` is configured; an unprivileged local user must not be able to rewrite it.
    release_pubkey_path: Path | None = None


def load_config(environ: dict[str, str] | None = None) -> Config:
    """Build a Config from the environment (defaults to os.environ).

    Reads:
      - SECURECHAT_DATA_DIR    : where ciphertext DB + blobs live (default ./data)
      - SECURECHAT_PORT        : TCP port to bind (default 8787)
      - SECURECHAT_IDENTITY_MAP: path to the host-local identity map JSON (optional)
      - SECURECHAT_ORIGIN      : the server's own origin the H5 guard enforces
                                 (default http://localhost:<port>)
    """
    env = os.environ if environ is None else environ

    data_dir = Path(env.get("SECURECHAT_DATA_DIR", DEFAULT_DATA_DIR))

    port_raw = env.get("SECURECHAT_PORT")
    port = int(port_raw) if port_raw else DEFAULT_PORT

    identity_map_raw = env.get("SECURECHAT_IDENTITY_MAP")
    identity_map_path = Path(identity_map_raw) if identity_map_raw else None

    expected_origin = env.get("SECURECHAT_ORIGIN") or f"http://localhost:{port}"
    # No-wildcard enforcement (B11 / Finding 6): a wildcard origin would defeat the
    # strict same-origin CORS + origin guard. Refuse it loudly rather than silently
    # opening the relay to any site.
    if "*" in expected_origin:  # subsumes the bare "*" case — any wildcard is refused
        raise ValueError("SECURECHAT_ORIGIN must be an exact origin, never a wildcard")

    # Allowed hosts for TrustedHostMiddleware (B11): explicit override, else derive
    # from the origin host + localhost. Never a wildcard. Starlette's TrustedHost
    # supports wildcard PATTERNS (`*`, `*.example.com`), so we drop ANY entry that
    # contains a `*` — not just the bare `*` (Finding 6) — so a wildcard pattern can
    # never widen the allowlist.
    hosts_raw = env.get("SECURECHAT_ALLOWED_HOSTS")
    if hosts_raw:
        allowed_hosts = tuple(
            h.strip()
            for h in hosts_raw.split(",")
            if h.strip() and "*" not in h
        )
        if not allowed_hosts:
            # The override was nothing but wildcard(s) — fall back to the safe
            # derived set rather than an empty (everything-rejected) allowlist.
            allowed_hosts = _default_allowed_hosts(expected_origin)
    else:
        allowed_hosts = _default_allowed_hosts(expected_origin)

    # C2 self-IP guard set: the service's own tailnet address(es) so a request FROM
    # the server box (which whois-resolves to the owner) is rejected pre-whois. =
    # explicit SECURECHAT_SELF_IPS  ∪  the IP-valued allowed_hosts (the addresses the
    # service is reached at are its own).
    #   * allowed_hosts legitimately carries HOSTNAMES too, so non-IP entries there are
    #     filtered out silently.
    #   * SECURECHAT_SELF_IPS is an explicit SECURITY knob: a malformed entry FAILS LOUD
    #     (raise) rather than being silently dropped — a typo there must never silently
    #     disable the C2 guard (Codex finding).
    explicit_self = [
        s.strip() for s in (env.get("SECURECHAT_SELF_IPS") or "").split(",") if s.strip()
    ]
    for s in explicit_self:
        if not _is_ip(s):
            raise ValueError(
                f"SECURECHAT_SELF_IPS contains a non-IP entry {s!r} — fix or remove it "
                "(a malformed self-IP must not silently disable the C2 self-IP guard)"
            )
    self_ips = tuple(
        dict.fromkeys(  # de-dupe, preserve order
            (*explicit_self, *(h for h in allowed_hosts if _is_ip(h)))
        )
    )

    def _int_env(name: str, default: int) -> int:
        raw = env.get(name)
        return int(raw) if raw else default

    # Client release (B5). SECURECHAT_CLIENT_DIST points at the built+signed release
    # dir; unset => API-only (no client served), the unchanged default behavior.
    client_dist_raw = env.get("SECURECHAT_CLIENT_DIST")
    client_dist = Path(client_dist_raw) if client_dist_raw else None
    # Pinned release public key: required whenever SECURECHAT_CLIENT_DIST is set.
    pubkey_raw = env.get("SECURECHAT_RELEASE_PUBKEY")
    release_pubkey_path = Path(pubkey_raw) if pubkey_raw else DEFAULT_RELEASE_PUBKEY

    return Config(
        data_dir=data_dir,
        port=port,
        identity_map_path=identity_map_path,
        expected_origin=expected_origin,
        allowed_hosts=allowed_hosts,
        max_blob_bytes=_int_env("SECURECHAT_MAX_BLOB_BYTES", DEFAULT_MAX_BLOB_BYTES),
        per_user_quota_bytes=_int_env(
            "SECURECHAT_PER_USER_QUOTA_BYTES", DEFAULT_PER_USER_QUOTA_BYTES
        ),
        global_cap_bytes=_int_env(
            "SECURECHAT_GLOBAL_CAP_BYTES", DEFAULT_GLOBAL_CAP_BYTES
        ),
        unreferenced_ttl_s=_int_env(
            "SECURECHAT_UNREFERENCED_TTL_S", DEFAULT_UNREFERENCED_TTL_S
        ),
        max_request_bytes=_int_env(
            "SECURECHAT_MAX_REQUEST_BYTES", DEFAULT_MAX_REQUEST_BYTES
        ),
        client_dist=client_dist,
        release_pubkey_path=release_pubkey_path,
        self_ips=self_ips,
    )


def _is_ip(s: str) -> bool:
    """True if `s` parses as an IPv4/IPv6 address (so we only put real IPs into the
    C2 self-IP set — a hostname allowed_host or a typo is ignored, never handed to the
    auth path where an unparseable self-IP would fail-closed on every request)."""
    import ipaddress

    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def _default_allowed_hosts(expected_origin: str) -> tuple[str, ...]:
    """Derive the TrustedHost allowlist from the origin host plus localhost.

    Parses the host out of `scheme://host[:port]` (dropping any port — the Host
    header may or may not carry one, and TrustedHostMiddleware matches the host
    name). Always includes `localhost`/`127.0.0.1` for a local bind. Never returns
    a wildcard.
    """
    from urllib.parse import urlsplit

    hosts: list[str] = []
    try:
        host = urlsplit(expected_origin).hostname
    except ValueError:
        host = None
    if host:
        hosts.append(host)
    for local in ("localhost", "127.0.0.1"):
        if local not in hosts:
            hosts.append(local)
    return tuple(hosts)


def load_identity_map(config: Config) -> dict[str, dict]:
    """Load the host-local tailnet-login -> {userId, role} map, if configured.

    Returns an empty dict when no path is set or the file is absent. The map is a
    host-local secret and is never committed to the repository.
    """
    path = config.identity_map_path
    if path is None or not path.exists():
        return {}
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)
