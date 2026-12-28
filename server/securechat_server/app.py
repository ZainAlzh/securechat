"""FastAPI application factory + production hardening for the SecureChat blind
relay (Task 2.8, spec M3 / M7, amendments B6 / B11).

This is the CAPSTONE that ASSEMBLES the server. It does NOT re-implement any auth,
membership, or blind-relay logic — it wires the already-built, already-tested
routers together behind the SHARED B4 gates and layers the production hardening on
top:

  Assembly
  --------
  * `build_api`        (Task 2.5) — REST + the shared B4 session gate
    (`router.require_session`) + the framework-agnostic handshake authenticator
    (`router.authenticate_handshake`) + the one-use WS-ticket authenticator
    (`router.authenticate_ws_ticket`, Finding F5). It also takes the OPTIONAL
    live-push callback `on_message` we supply below.
  * `build_blobs_router` (Task 2.6) — opaque encrypted-blob store, REUSING the API
    router's `require_session` gate and the SAME `Db`. Its blob-policy knobs
    (max bytes / per-user quota / global cap) come from config (B10).
  * `build_ws`         (Task 2.7) — authenticated WebSocket push + presence,
    REUSING the API router's one-use ticket authenticator
    (`router.authenticate_ws_ticket`, F5). Returns `(router, hub)`.

  Live-push integration (the deferred 2.5/2.7 wiring)
  ---------------------------------------------------
  The factory supplies `hub.broadcast_envelope` as `build_api(on_message=...)`, so
  a successfully-stored message is pushed live to connected members as the SAME
  opaque envelope — WITHOUT a circular import (the API never imports the WS layer;
  the dependency is injected here, after both routers exist) and WITHOUT breaking
  the blind relay (only ciphertext + signature travel).

  Hardening (M3 / M7 / B6 / B11)
  ------------------------------
  * `/docs`, `/redoc`, `/openapi.json` are all disabled -> 404 (B11).
  * `TrustedHostMiddleware` — only configured hosts (no wildcard) (B11).
  * Strict same-origin CORS — only the configured origin, no `*` (B11).
  * Security headers on EVERY response — the full B6 CSP (header is the source of
    truth), `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and
    `Cross-Origin-Resource-Policy: same-origin`. The blob route's own
    `Content-Type: application/octet-stream` + `Content-Disposition: attachment`
    are preserved (we only ADD headers, never clobber the body's content type).
  * Request-body size limit -> 413 for non-blob requests (B11). The blob route is
    EXEMPT (it has its own streamed `max_blob_bytes` cap) so we never double-cap it.
  * No debug / no reload (a deploy-layer property; the factory enables neither).
  * Proxy headers are NEVER trusted (M4) — we do not add ProxyHeadersMiddleware and
    the source IP is read straight off the transport in `api.py`.
  * Generic 500 handler (M7) — an unexpected error returns a GENERIC body to the
    client; the detail goes only to a local logger that NEVER logs request bodies,
    ciphertext, wrapped keys, passphrases, or identity values.

Blind-relay discipline holds throughout: nothing here reads, stores, transforms,
or logs plaintext / keys / passphrases; rejections and errors are generic.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from collections.abc import Callable

from fastapi import FastAPI
from fastapi.responses import JSONResponse
from starlette.middleware.cors import CORSMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .api import build_api, derive_conversations
from .blobs import BlobStore, build_blobs_router
from .challenge import ChallengeStore
from .config import Config, load_config
from .db import Db
from .identity_auth import default_whois
from .ws import ConnectionHub, build_ws

__all__ = ["CSP_VALUE", "SECURITY_HEADERS", "AppContext", "asgi_app", "create_app"]

# Logger for SERVER-SIDE detail only (M7). It is the operator's protected local
# log; it must NEVER receive a request body, ciphertext, wrapped key, passphrase,
# or any identity value. We log only generic event strings here.
_log = logging.getLogger("securechat.server")

# The exact Content-Security-Policy header (amendment B6). The HEADER is the source
# of truth (not a meta tag). Trusted Types + a tight default-src lock the client
# down to first-party, no-eval, no-inline-script, no plugins, blob: images only.
CSP_VALUE = (
    "default-src 'self'; "
    # `'wasm-unsafe-eval'` is REQUIRED so the browser may compile + instantiate the
    # libsodium WebAssembly module (libsodium-wrappers-sumo loads a WASM blob via
    # `WebAssembly.instantiate`; under a bare `script-src 'self'` the browser blocks
    # it and ALL crypto — identity gen, key wrap, signing — fails, so the app cannot
    # function). It is the NARROW directive: it permits ONLY WASM compilation, NOT
    # general JS `eval()` / `new Function()` (that would need the broader, forbidden
    # `'unsafe-eval'`). No inline script is allowed; Trusted Types still required.
    "script-src 'self' 'wasm-unsafe-eval'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'; "
    "form-action 'none'; "
    "connect-src 'self'; "
    "img-src 'self' blob:; "
    "worker-src 'none'; "
    "require-trusted-types-for 'script'; "
    "trusted-types securechat"
)

# Static security headers added to EVERY response (B6). These are ADDED, never used
# to override a route's own Content-Type / Content-Disposition (the blob download
# contract must survive — H7).
SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": CSP_VALUE,
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-origin",
    # HSTS: the origin is served over HTTPS (Tailscale cert + uvicorn TLS). CONSERVATIVE
    # for the first rollout — short max-age (1 day), NO preload / includeSubDomains — so a
    # cert lapse or renewal hiccup on the tailnet host can't hard-brick browser access with
    # no HTTP fallback. Raise max-age later once renewal has proven itself over a cycle.
    "Strict-Transport-Security": "max-age=86400",
}


@dataclass(frozen=True)
class AppContext:
    """Handles the factory wires up, returned alongside the app so the caller (the
    uvicorn entrypoint, or a test) can drive/inspect them without re-deriving.

    * `db`              — the wired `Db` (the factory may have created it).
    * `challenge_store` — the per-session Ed25519 challenge store.
    * `hub`             — the WS `ConnectionHub` (the live-push target).
    * `blob_store`      — the opaque on-disk blob store.
    * `config`          — the resolved `Config`.
    """

    db: Db
    challenge_store: ChallengeStore
    hub: ConnectionHub
    blob_store: BlobStore
    config: Config


class _HardeningMiddleware:
    """OUTERMOST pure-ASGI middleware: it (1) ADDS the B6 security headers to EVERY
    HTTP response, and (2) catches any exception that escapes the inner app and
    turns it into a GENERIC, header-bearing 500 — WITHOUT re-raising and WITHOUT
    logging any secret / identity (M7).

    Why outermost + why both jobs in one place:

      * Headers on EVERYTHING (amendment B6 / Finding 1): being the outermost user
        middleware, it decorates responses from EVERY inner layer — a normal 200, an
        auth 401/403, a 413 from the size guard, the blob octet-stream download, AND
        the responses TrustedHost / CORS generate (a forged-Host 400, a preflight).
        It only APPENDS the security header set (replacing any duplicate of those
        names); it never touches the route's own Content-Type / Content-Disposition,
        so the blob download contract (H7) survives.

      * Generic 500 here, not via `@app.exception_handler` (Finding 5): Starlette's
        `ServerErrorMiddleware` (the absolute outermost layer) ALWAYS RE-RAISES after
        an installed 500 handler runs, so uvicorn would still log the original
        traceback — which could carry a secret-shaped exception message (M7). By
        catching the exception in THIS user middleware (inside ServerErrorMiddleware)
        and returning a response WITHOUT re-raising, the exception never reaches
        ServerErrorMiddleware, so nothing logs the traceback. We log ONE sanitized
        line: the exception TYPE (never its message) + the method + the ROUTE
        TEMPLATE (e.g. `/conversations/{conv_id}/messages`, never the identity-
        bearing real path — Finding 4). The client gets a generic body only.
    """

    def __init__(self, app: ASGIApp):
        self.app = app
        # Pre-encode once: ASGI headers are (bytes, bytes) pairs.
        self._headers = [
            (k.lower().encode("latin-1"), v.encode("latin-1"))
            for k, v in SECURITY_HEADERS.items()
        ]
        self._names = {k for k, _ in self._headers}

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            # WebSocket / lifespan: no HTTP response headers to harden here.
            await self.app(scope, receive, send)
            return

        started = False

        async def send_with_headers(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                # Drop any pre-existing copy of our security headers, then append
                # ours, so we never duplicate and always win on the security set.
                raw = [
                    (name, value)
                    for (name, value) in message.get("headers", [])
                    if name.lower() not in self._names
                ]
                raw.extend(self._headers)
                message = {**message, "headers": raw}
            await send(message)

        try:
            await self.app(scope, receive, send_with_headers)
        except Exception as exc:
            # Log a GENERIC, secret-free line only. The exception TYPE is safe; its
            # message is NOT logged (it could embed a secret-shaped value). The
            # ROUTE TEMPLATE (not the real path) avoids logging user identities.
            route = scope.get("route")
            route_path = getattr(route, "path", None) or "<unmatched>"
            _log.error(
                "unhandled server error: %s on %s %s",
                type(exc).__name__,
                scope.get("method", "?"),
                route_path,
            )
            if started:
                # The response already began streaming; we cannot replace it. Let
                # the connection error out rather than emit a second response.
                raise
            response = JSONResponse(
                {"detail": "internal server error"},
                status_code=500,
                headers=dict(SECURITY_HEADERS),
            )
            await response(scope, receive, send)


class _MaxBodySizeMiddleware:
    """Pure-ASGI middleware that rejects an oversized NON-blob request body with
    413 before the route runs (amendment B11).

    Two layers, fail-closed:
      1. a declared `Content-Length` over the cap -> immediate 413 (no body read),
      2. otherwise the body is BUFFERED up to `max_bytes + 1`; the moment the count
         exceeds the cap the request is rejected 413 (so a missing/lying/chunked
         Content-Length cannot bypass it). The buffered body is then replayed to the
         route unchanged. Buffering is safe here because this guard runs ONLY on the
         small non-blob (JSON) routes — the large blob upload is exempt.

    ONLY the blob UPLOAD route (`POST /blobs`, exact path + method) is EXEMPT: it
    streams and caps itself at `max_blob_bytes` (blobs.py). A single global cap small
    enough for JSON would wrongly reject a legitimate 25 MB attachment, while one
    large enough for attachments would not protect the JSON routes — so each path
    keeps the RIGHT cap (no double-capping). The exemption is path-EXACT + method-
    EXACT (Finding 3): `GET /blobs/{id}` (no legitimate body), `/blobsXYZ`, and a
    `POST /blobs/not-a-route` are all still capped by this global guard.
    GET/HEAD/OPTIONS carry no body and pass straight through anyway.
    """

    def __init__(
        self,
        app: ASGIApp,
        *,
        max_bytes: int,
        exempt_paths: tuple[str, ...],
        exempt_methods: tuple[str, ...],
    ):
        self.app = app
        self.max_bytes = max_bytes
        self.exempt_paths = frozenset(exempt_paths)
        self.exempt_methods = frozenset(m.upper() for m in exempt_methods)

    def _is_exempt(self, scope: Scope) -> bool:
        # EXACT path + EXACT method only (no prefix match) so the exemption cannot
        # be widened to a sibling path or a different verb (Finding 3).
        path = scope.get("path", "")
        method = scope.get("method", "").upper()
        return path in self.exempt_paths and method in self.exempt_methods

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or self._is_exempt(scope):
            await self.app(scope, receive, send)
            return

        # (1) Cheap precheck on a declared Content-Length — reject before any read.
        for name, value in scope.get("headers", []):
            if name == b"content-length":
                try:
                    if int(value) > self.max_bytes:
                        await self._too_large(send)
                        return
                except ValueError:
                    # A malformed Content-Length: don't 413 a number we cannot read;
                    # the streamed buffer below still bounds the actual bytes.
                    pass
                break

        # (2) Buffer the body with a hard cap (the real authority for a chunked or
        # absent Content-Length). Stop and reject the instant the cap is exceeded —
        # never buffer more than max_bytes + a single trailing chunk.
        chunks: list[bytes] = []
        total = 0
        more = True
        while more:
            message = await receive()
            if message["type"] != "http.request":
                # A disconnect (or other) message before the body finished — replay
                # what we have; the route will see the disconnect via the replay.
                chunks.append(b"")  # sentinel; handled by the replay's more_body
                break
            body = message.get("body", b"")
            total += len(body)
            if total > self.max_bytes:
                await self._too_large(send)
                return
            chunks.append(body)
            more = message.get("more_body", False)

        buffered = b"".join(chunks)
        replayed = False

        async def replay_receive() -> Message:
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": buffered, "more_body": False}
            # After the body is delivered, defer to the real transport (so a route
            # awaiting a disconnect still gets it).
            return await receive()

        await self.app(scope, replay_receive, send)

    @staticmethod
    async def _too_large(send: Send) -> None:
        response = JSONResponse({"detail": "payload too large"}, status_code=413)
        await response(  # type: ignore[call-arg]
            {"type": "http"}, _empty_receive, send
        )


async def _empty_receive() -> Message:
    return {"type": "http.request", "body": b"", "more_body": False}


def create_app(
    *,
    config: Config | None = None,
    db: Db | None = None,
    blob_data_dir: str | None = None,
    identity_map: dict | None = None,
    whois: Callable[[str], dict] = default_whois,
    self_ips: set[str] | None = None,
    challenge_store: ChallengeStore | None = None,
) -> tuple[FastAPI, AppContext]:
    """Assemble the hardened SecureChat app.

    Everything is injectable so tests can wire a tmp DB + fake whois, and so the
    real entrypoint can pass the host-local identity map. Defaults:
      * `config`         — `load_config()` from the environment if omitted.
      * `db`             — opened at `config.data_dir / 'securechat.sqlite'` and
                           `init_schema()`'d if omitted; an injected db is used as-is
                           (the caller owns its lifecycle).
      * `blob_data_dir`  — `config.data_dir / 'blobs'` if omitted.
      * `identity_map`   — `load_identity_map(config)` if omitted.

    Returns `(app, AppContext)` so the caller can reach the db / hub / blob store.
    """
    if config is None:
        config = load_config()
    # Defensive no-wildcard origin check (Finding 6, belt-and-suspenders): a caller
    # may construct a Config directly without going through `load_config` (which
    # already rejects a wildcard origin). A wildcard origin would defeat the strict
    # same-origin CORS + the origin guard, so refuse it here too.
    if "*" in config.expected_origin:
        raise ValueError("config.expected_origin must be an exact origin, never a wildcard")
    if identity_map is None:
        from .config import load_identity_map

        identity_map = load_identity_map(config)

    # --- the Db (ciphertext-only; WAL-enabled in Db.__init__) ----------------
    if db is None:
        data_root = config.data_dir
        from pathlib import Path

        data_root = Path(str(data_root))
        data_root.mkdir(parents=True, exist_ok=True)
        db = Db(data_root / "securechat.sqlite")
        db.init_schema()

    # --- blob store (opaque on-disk bytes) -----------------------------------
    if blob_data_dir is None:
        from pathlib import Path

        blob_data_dir = str(Path(str(config.data_dir)) / "blobs")
    blob_store = BlobStore(blob_data_dir)

    if challenge_store is None:
        challenge_store = ChallengeStore()

    # --- disable the interactive docs + schema endpoints (B11) ---------------
    # Passing None for all three makes FastAPI register NO route for them, so they
    # 404 (and no schema is ever generated/served).
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    # --- WS push hub (built first so the API can push to it) ------------------
    # We need the hub to wire the API's live-push callback, but the WS router needs
    # the API's `authenticate_ws_ticket` (F5). Resolve the cycle WITHOUT a circular
    # import: build the API with a deferred callback that forwards to the hub once
    # it exists, then build the WS (which gives us the hub).
    _hub_holder: dict[str, ConnectionHub] = {}

    def _on_message(conv_id: str, envelope: dict) -> None:
        hub = _hub_holder.get("hub")
        if hub is not None:
            hub.broadcast_envelope(conv_id, envelope)

    # C2 self-IP guard (spec §15·C2): production (asgi_app) passes NO self_ips, so fall
    # back to the config-derived set — the server's own tailnet address(es) — so a
    # request whose source IP is the server's own is rejected before whois (otherwise it
    # would whois-resolve to the OWNER identity). An explicit arg (tests) still wins.
    effective_self_ips = set(self_ips) if self_ips is not None else set(config.self_ips)

    # --- REST API (shared B4 gates live here) --------------------------------
    allowed_conversations = derive_conversations(identity_map)
    api_router = build_api(
        db=db,
        challenge_store=challenge_store,
        expected_origin=config.expected_origin,
        identity_map=identity_map,
        allowed_conversations=allowed_conversations,
        whois=whois,
        self_ips=effective_self_ips,
        on_message=_on_message,
    )

    # --- WS push + presence (reuses the API's one-use ticket authenticator) ---
    # Finding F5: the WS path authenticates with a single-use `?ticket=` token
    # (minted by the authenticated `POST /ws/ticket` route), since a native browser
    # WebSocket cannot send the X-SecureChat header. It funnels into the same
    # session/identity gate the REST path uses.
    #
    # WS analog of Finding F1: pass the CURRENT-pinned-key oracle so the hub revokes
    # a live socket whose key a confirmed rotation has superseded (it would otherwise
    # keep receiving pushes until it disconnects, filtered only by membership). The
    # oracle reads the SAME `Db` the REST F1 eviction uses, so the two paths agree.
    def _current_sign_pub(user_id: str) -> str | None:
        ident = db.get_identity(user_id)
        return None if ident is None else ident["ed25519_pub"]

    ws_router, hub = build_ws(
        authenticate_ws_ticket=api_router.authenticate_ws_ticket,  # type: ignore[attr-defined]
        allowed_conversations=allowed_conversations,
        current_sign_pub=_current_sign_pub,
    )
    _hub_holder["hub"] = hub

    # --- blob store router (reuses the API's session gate + the Db) -----------
    blob_router = build_blobs_router(
        db=db,
        blob_store=blob_store,
        require_session=api_router.require_session,  # type: ignore[attr-defined]
        allowed_conversations=allowed_conversations,
        max_blob_bytes=config.max_blob_bytes,
        per_user_quota_bytes=config.per_user_quota_bytes,
        global_cap_bytes=config.global_cap_bytes,
    )

    app.include_router(api_router)
    app.include_router(blob_router)
    app.include_router(ws_router)

    # --- same-origin client bundle serving + B5 verify-before-serve -----------
    # When SECURECHAT_CLIENT_DIST is set, serve the SIGNED client release from THIS
    # app (same origin as the API) — but ONLY after verifying the detached Ed25519
    # signature + every asset hash against the PINNED public key (release.py, spec
    # C1 / amendment B5 / deploy/SERVER_HOOK.md). The static routes are registered
    # AFTER the API routers so the API routes always take precedence; the catch-all
    # never shadows an API path. Verified bytes are loaded into memory and served
    # immutably (TOCTOU: a post-startup on-disk tamper can never be served).
    #
    # Fail closed: if a release dir is configured but does NOT verify, REFUSE TO
    # START (raise) — the server never serves a single unverified byte. When unset,
    # the server is API-only and behaves EXACTLY as before (so the 245 tests stay
    # green and nothing changes for the API-only deploy path).
    if config.client_dist is not None:
        from pathlib import Path as _Path

        from .release import ReleaseVerificationError, verify_release
        from .static_serve import mount_static_release

        pubkey_path = config.release_pubkey_path
        if pubkey_path is None:
            raise ReleaseVerificationError(
                "SECURECHAT_RELEASE_PUBKEY is required when SECURECHAT_CLIENT_DIST is set"
            )
        try:
            verified = verify_release(_Path(config.client_dist), _Path(pubkey_path))
        except ReleaseVerificationError as exc:
            # Generic, secret-free log (the bundle/manifest are public; we still keep
            # the message generic). Fail closed: do not serve an unverified client.
            _log.error("client release verification FAILED: %s", type(exc).__name__)
            raise
        mount_static_release(app, verified)
        app.state.release = verified

    # --- middleware (added LAST so they wrap the routes) ----------------------
    # Starlette stacks user middleware so the LAST one added is OUTERMOST. We add in
    # this order so the effective request flow is, from the outside in:
    #   _HardeningMiddleware -> _MaxBodySize -> TrustedHost -> CORS -> routes.
    #
    # _HardeningMiddleware is OUTERMOST so its security headers ride on EVERY
    # response — including the responses TrustedHost (forged-Host 400) and CORS
    # (preflight) generate — and so its generic-500 catch sits inside Starlette's
    # ServerErrorMiddleware and prevents the secret-leaking traceback re-raise (M7).
    #
    # _MaxBodySize sits ABOVE TrustedHost/CORS so an oversized body is capped even on
    # a CORS preflight (OPTIONS) or a forged-Host request — there is no path that
    # reaches the inner app with an over-cap body (closes the preflight-bypass edge).
    # It still exempts ONLY the exact `POST /blobs` (which has its own stream cap).
    # Strict same-origin CORS: ONLY our own origin, never a wildcard. Credentials
    # are allowed so the session header round-trips; methods/headers are bounded to
    # what the client actually uses.
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[config.expected_origin],
        allow_credentials=True,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type", "X-SecureChat", "X-SecureChat-Session", "X-Conversation"],
    )
    # TrustedHost: reject a forged Host header. Inside the hardening wrapper so its
    # 400 still carries the security headers. Defensively drop ANY wildcard entry
    # (Finding 6) here too, so the no-wildcard guarantee holds even when a caller
    # passes a Config built WITHOUT going through `load_config` (which already
    # filters). Starlette TrustedHost treats `*`/`*.x` as wildcard patterns.
    allowed = [h for h in config.allowed_hosts if "*" not in h] or [
        "localhost",
        "127.0.0.1",
    ]
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=allowed)
    # Body-size guard ABOVE TrustedHost/CORS so an oversized body is capped on every
    # path (incl. a CORS preflight or a forged-Host request) — no over-cap body ever
    # reaches the inner app. Exempts ONLY the exact `POST /blobs` (own stream cap).
    app.add_middleware(
        _MaxBodySizeMiddleware,
        max_bytes=config.max_request_bytes,
        exempt_paths=("/blobs",),
        exempt_methods=("POST",),
    )
    # Hardening wrapper OUTERMOST (added last): security headers on every response +
    # the generic, non-re-raising 500 boundary (M7).
    app.add_middleware(_HardeningMiddleware)

    # Expose the wired handles on app.state too (parity with the test harness and
    # convenient for the uvicorn entrypoint). These are object handles, not secrets.
    app.state.db = db
    app.state.challenge_store = challenge_store
    app.state.hub = hub
    app.state.blob_store = blob_store
    app.state.sessions = api_router.sessions  # type: ignore[attr-defined]

    ctx = AppContext(
        db=db,
        challenge_store=challenge_store,
        hub=hub,
        blob_store=blob_store,
        config=config,
    )
    return app, ctx


def asgi_app() -> FastAPI:
    """Zero-arg ASGI factory for `uvicorn --factory securechat_server.app:asgi_app`.

    The systemd unit (`deploy/securechat.service`) runs uvicorn with
    `--factory`, which requires a callable returning ONLY the ASGI app — not the
    `(FastAPI, AppContext)` tuple `create_app()` returns. This is a thin, additive
    wrapper: it builds the fully-hardened app from the process ENVIRONMENT exactly
    as production drives it (`create_app()` with no args -> `load_config()` from the
    env, the real on-disk `Db` at the configured data dir, the host-local identity
    map, the production `tailscale whois`), and returns just the FastAPI app.

    It does NOT change `create_app`'s signature or behavior — the test suite and the
    parallel session depend on that. The returned app carries the same routes,
    middleware, and B6 security headers `create_app` always wires.
    """
    app, _ctx = create_app()
    return app
