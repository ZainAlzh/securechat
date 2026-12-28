"""Tailscale-identity authentication for the SecureChat blind relay (Task 2.2).

The server is reachable only over Tailscale and has NO app password: "login =
Tailscale identity". For an authenticated request we take the connecting
*source IP*, classify it with the stdlib `ipaddress` module, and only then ask
Tailscale who that IP belongs to (`tailscale whois --json <ip>`). The tailnet
login is mapped to a SecureChat account via a host-local identity map.

Security requirement (spec C2) — this is the whole point of the IP gate:
a local process running ON the server host hitting the app at 127.0.0.1, over
the LAN, or at the host's OWN tailnet IP would otherwise `whois`-resolve to the
owner. Those origins MUST be rejected. We never trust "source IP == owner"
without first rejecting local/self origins. Task 2.3 adds an Ed25519 possession
challenge on top of this (amendment B4).

Discipline:
  * Identity is read STRICTLY from `UserProfile.LoginName` — never from display
    text, and NEVER from a client-supplied header (no X-Forwarded-For).
  * Fail closed everywhere: any doubt -> AuthError. A malformed IP, a whois
    timeout, a non-zero exit, unparseable output, or a missing login all raise
    AuthError rather than leaking through.
  * The default whois calls `tailscale` with an argument list (no shell=True),
    so no user-influenced string ever reaches a shell.
"""

from __future__ import annotations

import ipaddress
import json
import subprocess
from collections.abc import Callable

__all__ = ["AuthError", "default_whois", "resolve_account"]

# Tailscale hands out addresses from the CGNAT range 100.64.0.0/10. A genuine
# tailnet peer's source IP must live inside this block; anything else is not a
# tailnet origin and we refuse to whois it.
_TAILSCALE_CGNAT = ipaddress.ip_network("100.64.0.0/10")

# How long we let `tailscale whois` run before giving up (fail closed).
_WHOIS_TIMEOUT_S = 5.0


class AuthError(Exception):
    """Raised whenever a request cannot be trusted as a known tailnet identity.

    Covers every rejection path: local/loopback/LAN/self source IPs, non-tailnet
    IPs, malformed IPs, whois failures, missing logins, and unknown identities.
    The API layer (later task) maps this to an HTTP 401/403; it deliberately
    carries no detail that would help an attacker distinguish the cause.
    """


def default_whois(ip: str) -> dict:
    """Production whois: run `tailscale whois --json <ip>` and parse its stdout.

    Called only AFTER the IP has been classified as a tailnet (CGNAT) address,
    so `ip` is already a validated address string. We still pass it as a single
    list argument (never via a shell) and fail closed on timeout, non-zero exit,
    or unparseable JSON.
    """
    try:
        proc = subprocess.run(
            ["tailscale", "whois", "--json", ip],
            capture_output=True,
            text=True,
            timeout=_WHOIS_TIMEOUT_S,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        # Timeout, or tailscale binary missing / not executable -> fail closed.
        raise AuthError("tailscale whois failed") from exc

    if proc.returncode != 0:
        raise AuthError("tailscale whois returned non-zero exit")

    try:
        return json.loads(proc.stdout)
    except (json.JSONDecodeError, ValueError) as exc:
        raise AuthError("tailscale whois output not parseable") from exc


def _reject_non_tailnet_ip(
    src_ip: str, self_ips: set[str]
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Classify `src_ip` and raise AuthError unless it is a trustworthy tailnet IP.

    Rejections (each -> AuthError):
      * a malformed / unparseable address,
      * loopback (127.0.0.0/8, ::1),
      * RFC1918 private ranges (10/8, 172.16/12, 192.168/16) or link-local,
      * any address in `self_ips` (the server host's own tailnet IP(s)),
      * anything outside the Tailscale CGNAT range 100.64.0.0/10.

    Returns the parsed address object on success.
    """
    # Self-IP check first: the server's own tailnet IP IS inside CGNAT, so it would
    # otherwise pass the range test below. Compare normalized addresses so that
    # equivalent textual forms (e.g. IPv6) still match.
    try:
        addr = ipaddress.ip_address(src_ip)
    except ValueError as exc:
        raise AuthError("malformed source IP") from exc

    normalized_self = set()
    for s in self_ips:
        try:
            normalized_self.add(ipaddress.ip_address(s))
        except ValueError:
            # A bad entry in the self-IP set must not silently weaken the gate.
            raise AuthError("malformed self IP in configuration") from None
    if addr in normalized_self:
        raise AuthError("source IP is the server's own address")

    # Loopback (127.0.0.0/8, ::1) — a process on the box hitting localhost.
    if addr.is_loopback:
        raise AuthError("loopback source IP rejected")

    # RFC1918 private ranges + link-local. `is_private` covers 10/8, 172.16/12,
    # 192.168/16 (and a few others); `is_link_local` covers 169.254/16 + fe80::/10.
    # Note: the CGNAT 100.64/10 range is NOT flagged private by ipaddress, so a
    # genuine tailnet IP survives this check.
    if addr.is_link_local:
        raise AuthError("link-local source IP rejected")
    if addr.is_private and addr not in _TAILSCALE_CGNAT:
        raise AuthError("private/LAN source IP rejected")

    # Finally require the address to actually be a tailnet (CGNAT) address.
    if addr not in _TAILSCALE_CGNAT:
        raise AuthError("source IP is not a tailnet address")

    return addr


def resolve_account(
    src_ip: str,
    id_map: dict,
    whois: Callable[[str], dict] = default_whois,
    self_ips: set[str] | None = None,
) -> dict:
    """Resolve a connecting tailnet source IP to a SecureChat account.

    Steps (fail closed at every one):
      1. Classify `src_ip`. Reject loopback / LAN / link-local / self / malformed
         / non-tailnet addresses (spec C2) — see `_reject_non_tailnet_ip`.
      2. Ask Tailscale who owns the IP via `whois(src_ip)` and read the login
         STRICTLY from `UserProfile.LoginName`. Missing/empty -> AuthError.
      3. Look the login up in `id_map`; absent -> AuthError.

    On success returns the account dict from the map, augmented with the resolved
    tailnet `login` so the later Ed25519 challenge layer (Task 2.3 / amendment
    B4) can bind to {userId, login, source IP, ...}. The original map entry is
    not mutated.

    Identity is taken ONLY from the IP-driven whois result; no client-supplied
    header is ever consulted.
    """
    self_ips = self_ips or set()

    # 1. IP gate — this is what stops a local host-side process being treated
    #    as the owner. Must come before any whois.
    _reject_non_tailnet_ip(src_ip, self_ips)

    # 2. Resolve the tailnet identity from the IP. Anything the whois callable
    #    raises that isn't already an AuthError is treated as a failure to
    #    resolve (fail closed) rather than crashing the request.
    try:
        info = whois(src_ip)
    except AuthError:
        raise
    except Exception as exc:
        raise AuthError("tailscale whois failed") from exc

    login = None
    if isinstance(info, dict):
        profile = info.get("UserProfile")
        if isinstance(profile, dict):
            login = profile.get("LoginName")
    if not isinstance(login, str) or not login.strip():
        raise AuthError("no tailnet login on whois result")
    login = login.strip()

    # 3. Map the verified tailnet login to a SecureChat account.
    account = id_map.get(login)
    if account is None:
        raise AuthError("tailnet login is not a known account")

    # Return a copy augmented with the resolved login (don't mutate the caller's
    # map). Binding the login here lets Task 2.3 tie the challenge to it.
    resolved = dict(account)
    resolved.setdefault("login", login)
    return resolved
