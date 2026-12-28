"""Origin / Fetch-Metadata guard for the SecureChat blind relay (Task 2.4).

Spec H5 (CSRF / cross-site abuse). The server authenticates by Tailscale source
identity (Task 2.2) + an Ed25519 possession challenge (Task 2.3). Neither stops a
*hostile web page*, loaded in a tailnet peer's already-authenticated browser, from
silently issuing state-changing requests with the browser's ambient credentials
(classic CSRF). This guard closes that hole on every write and on the WebSocket
handshake by demanding three independent same-origin signals that a cross-origin
attacker page cannot all forge:

  1. `Origin` header EXACTLY equals the server's own expected origin. A foreign or
     missing Origin on a write is refused (exact string compare — no prefix/suffix
     tricks).
  2. `Sec-Fetch-Site` (browser-set Fetch-Metadata the page cannot override) is in
     {"same-origin", "none"}. "cross-site" and "same-site" are refused; a missing
     value on a write is refused (a real modern browser always sends it).
  3. A custom `X-SecureChat: 1` request header. A cross-origin <form>/<img>/simple
     fetch cannot set a custom header without triggering a CORS preflight, which
     the server never approves — so its presence is further evidence of a
     same-origin, first-party caller.

Plain reads (GET/HEAD/OPTIONS) are SAFE methods and are left completely
unaffected: no Origin, Fetch-Metadata, or custom header is required. (Read
authorization is membership-enforced separately in Task 2.5; this guard is purely
the cross-site write/handshake gate.)

Design:
  * `check_origin(...)` is the framework-agnostic core — pure logic over already
    extracted header values — so BOTH the REST layer (Task 2.5, via the FastAPI
    dependency below) AND the WebSocket handshake (Task 2.7, which has no Request
    object) can call it. It raises `OriginError` on rejection (mirroring the
    `AuthError`/`ChallengeError` pattern in this package: pure modules raise a
    typed error; the HTTP/WS layer maps it).
  * `make_origin_guard(expected_origin)` returns a FastAPI dependency that pulls
    the headers off the `Request`, calls `check_origin`, and converts a rejection
    into a generic `HTTPException(403)`. The expected origin is configurable
    (passed in from config — see `securechat_server.config.Config.expected_origin`).

Discipline:
  * Fail closed: any missing/mismatched/ambiguous signal on a write -> reject.
  * Identity values, header contents, and the offending origin are NEVER logged or
    echoed back; the 403 carries a generic message only.
"""

from collections.abc import Callable

from fastapi import HTTPException, Request

__all__ = ["OriginError", "check_origin", "make_origin_guard"]

# HTTP methods that cannot change server state and therefore need no CSRF gate.
# Everything else (POST/PUT/PATCH/DELETE/...) is treated as state-changing.
_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

# Fetch-Metadata `Sec-Fetch-Site` values that indicate a first-party request:
#   * "same-origin" — fetched from a page of the exact same origin,
#   * "none"        — user-initiated (typed URL, bookmark) — no initiator site.
# "cross-site" and "same-site" (a sibling subdomain) are NOT trusted for writes.
_ALLOWED_FETCH_SITE = frozenset({"same-origin", "none"})

# The exact value required in the custom header.
_CUSTOM_HEADER_VALUE = "1"


class OriginError(Exception):
    """Raised when a state-changing request fails the cross-site / origin guard.

    Covers a foreign or missing `Origin`, a cross-site/same-site/missing
    `Sec-Fetch-Site`, and a missing/wrong custom `X-SecureChat` header. It
    deliberately carries no attacker-useful detail about which check failed; the
    HTTP layer maps it to a generic 403 and the WS handshake to a refused upgrade.
    """


def check_origin(
    *,
    method: str,
    expected_origin: str,
    origin: str | None,
    sec_fetch_site: str | None,
    x_securechat: str | None,
    require_custom_header: bool = True,
    require_sec_fetch_site: bool = True,
) -> None:
    """Enforce the same-origin write/handshake gate (spec H5). Raise on failure.

    Safe reads (GET/HEAD/OPTIONS, case-insensitive) are exempt and return
    immediately. For every other method ALL of the applicable signals must hold or
    `OriginError` is raised:

      * `origin` is present and equals `expected_origin` exactly (ALWAYS required),
      * `sec_fetch_site` is one of {"same-origin", "none"} — required by default; on
        a path where the browser does not reliably emit it (the native-WebSocket
        upgrade) the REQUIREMENT may be relaxed via `require_sec_fetch_site=False`,
        but a PRESENT value that is cross-site/same-site is STILL rejected,
      * `x_securechat` equals "1" — required by default; the native-WebSocket path
        (which cannot set a custom header) relaxes it via `require_custom_header=False`.

    The two relax flags exist ONLY for the WebSocket upgrade, where a native browser
    WebSocket cannot send the custom header and (empirically) does not always send
    `Sec-Fetch-Site`. The exact-Origin match is NEVER relaxed — it is the load-bearing
    cross-site signal for WS — and the WS path additionally requires a one-use ticket
    (api.authenticate_ws_ticket) that can only be minted over the FULLY-gated REST
    route, so dropping the two relaxable signals on WS does not open a CSRF hole.

    This function is intentionally pure (no FastAPI / Starlette / WS types) so the
    REST dependency and the WebSocket handshake can share one implementation.
    """
    # Safe reads are never state-changing — leave them entirely unguarded.
    if method.upper() in _SAFE_METHODS:
        return

    # 1. Custom header: a cross-origin simple request cannot set it (would force a
    #    preflight we never approve). Required by default; the WS path relaxes it.
    if require_custom_header and x_securechat != _CUSTOM_HEADER_VALUE:
        raise OriginError("origin guard rejected request")

    # 2. Fetch-Metadata: browser-set, page cannot override. When required, a missing
    #    value fails closed. When NOT required (WS upgrade — some browsers omit it),
    #    a missing value is tolerated, but a PRESENT value must still be first-party
    #    (a cross-site/same-site value is always rejected — never a downgrade hole).
    if sec_fetch_site is None:
        if require_sec_fetch_site:
            raise OriginError("origin guard rejected request")
    elif sec_fetch_site not in _ALLOWED_FETCH_SITE:
        raise OriginError("origin guard rejected request")

    # 3. Origin: must be present and an EXACT match for our own origin. Exact
    #    string equality (not prefix/suffix/substring) defeats `expected.evil.com`
    #    and `evil.com?expected` style tricks. A missing Origin on a write fails.
    #    NEVER relaxed — this is the load-bearing cross-site signal, incl. for WS.
    if origin is None or origin != expected_origin:
        raise OriginError("origin guard rejected request")


def make_origin_guard(expected_origin: str) -> Callable[..., None]:
    """Build a FastAPI dependency enforcing `check_origin` for the given origin.

    Usage (Task 2.5):
        guard = make_origin_guard(config.expected_origin)
        @app.post("/conversations/{id}/messages", dependencies=[Depends(guard)])
        ...

    The returned dependency reads `Origin`, `Sec-Fetch-Site`, and `X-SecureChat`
    off the incoming request and raises a generic `HTTPException(403)` on any
    failure. It deliberately leaks no detail about which signal was missing. The
    WebSocket handshake (Task 2.7) calls `check_origin` directly instead, since it
    has no `Request` to depend on.
    """

    def origin_guard(request: Request) -> None:
        try:
            check_origin(
                method=request.method,
                expected_origin=expected_origin,
                origin=request.headers.get("origin"),
                sec_fetch_site=request.headers.get("sec-fetch-site"),
                x_securechat=request.headers.get("x-securechat"),
            )
        except OriginError:
            # Generic 403 — never echo the offending origin/header (logging
            # hygiene + no attacker oracle for which check tripped).
            raise HTTPException(status_code=403, detail="forbidden") from None

    return origin_guard
