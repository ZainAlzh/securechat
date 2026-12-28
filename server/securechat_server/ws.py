"""Authenticated WebSocket push + presence for the SecureChat blind relay
(Task 2.7, spec M2 / amendment B4).

This layer delivers new ciphertext envelopes to the connected members of a
conversation in real time. It is held to the SAME blind-relay + auth invariants
as every REST route:

  * AUTHENTICATE BEFORE ACCEPT (B4) — a handshake is rejected and CLOSED *before*
    `websocket.accept()` unless it carries a resolved Tailscale identity (Task
    2.2), a valid one-use ticket bound to a verified Ed25519-challenge session
    (Finding F5), and passes the origin / Fetch-Metadata guard (Task 2.4). An
    un-authenticated peer never gets an open socket and never receives a single
    byte. The auth itself is NOT re-implemented here: we call the SAME ticket gate
    the API layer exposes (`api.build_api(...).authenticate_ws_ticket`), which
    funnels into the same `_validate_session` the REST path uses — one source of
    the session logic and the same in-process session table. A native browser
    WebSocket cannot send the X-SecureChat custom header, so the WS path waives it
    and authenticates with a short-lived single-use `?ticket=` token instead (the
    session token is never accepted on the WS path — no access-log leakage).

  * MEMBERSHIP AUTHZ (B8) — every connection is bound to ONE authenticated user.
    A broadcast to a conversation fans out ONLY to sockets whose user is one of
    that conversation's two members (looked up in the fixed 2-DM allowlist). A
    non-member's socket is never on the fan-out list for a conversation it does
    not belong to, so it can never receive that conversation's envelopes.

  * BLIND RELAY — the only thing pushed is the OPAQUE `Envelope` (per-recipient
    sealed ciphertext + the detached signature) the server already stores. There
    is no plaintext, key, or passphrase anywhere in this module to leak, and it
    logs nothing.

  * CONNECTION RATE LIMIT — a single source IP may hold at most
    `max_connections_per_ip` concurrent sockets; the next handshake from that IP
    is refused (closed before accept). This bounds a misbehaving/host-compromised
    peer's resource use without a background task.

Presence is deliberately simple (spec M2 "online dot"): on connect the server
sends the client a `presence` frame (`online: True`) and the hub counts the user
as online until every one of that user's sockets disconnects.

Delivery model (why a per-connection queue): in production a broadcast originates
from the message-POST path (a DIFFERENT request/coroutine), not from a frame the
WS client sent. Each accepted connection therefore owns an `asyncio.Queue`; the
connection's serve-loop awaits that queue and writes frames to the socket, while
`ConnectionHub.broadcast_envelope` simply ENQUEUES a frame onto each connected
member's queue. Enqueue is synchronous and event-loop-safe (it uses the loop's
`call_soon_threadsafe` when called from another thread), so any caller — the POST
route, a maintenance task, or a test — can push without being on the socket's
coroutine.
"""

from __future__ import annotations

import asyncio
import json
import threading
from collections.abc import Callable

from fastapi import APIRouter
from starlette.websockets import WebSocket, WebSocketDisconnect, WebSocketState

from .api import HandshakeError

__all__ = ["DEFAULT_MAX_CONNECTIONS_PER_IP", "ConnectionHub", "build_ws"]

# Default cap on concurrent WS connections from a single source IP. Generous for
# the real fleet (a handful of devices per user) but bounded; the deploy layer can
# tune it. The gate is what matters, not the exact number.
DEFAULT_MAX_CONNECTIONS_PER_IP = 8

# Application-level keepalive cadence (seconds). The server periodically enqueues a
# tiny `{"type":"ping"}` JSON frame onto each idle connection so app-layer traffic
# keeps flowing — an idle browser tab, a Tailscale relay, or any intermediary can
# silently drop a TCP/WS that sees no bytes for a minute or two, which is exactly the
# observed ~20-60s churn (`connection open` -> `connection closed` with no message
# in between). 25s is comfortably under the typical 60s idle-close while staying far
# below any sane per-connection cost (one short JSON frame). The client IGNORES the
# ping frame (unknown frame types are forward-compatible no-ops in api/ws.ts), so it
# is purely a "keep the pipe warm" beat — no pong is required at the app layer.
DEFAULT_KEEPALIVE_INTERVAL_S = 25.0

# WS handshake close codes. 1008 = policy violation (auth/authz refused); 1013 =
# try again later (rate limited).
_CLOSE_POLICY = 1008
_CLOSE_RATE_LIMITED = 1013


class _Connection:
    """One accepted WebSocket plus the queue its serve-loop drains.

    Holds NO secrets — only the public binding (user id, source IP, and the PINNED
    sign key the session authenticated under), the live socket, and an outbound
    frame queue. The queue is created on the connection's own event loop so
    cross-thread enqueues can be marshalled back onto it.

    `sign_pub` is the account's pinned Ed25519 PUBLIC key (base64url) captured from
    the authenticated session at accept time. It is the live-revocation key: the
    hub re-checks it against the CURRENT pinned key on every fan-out and closes a
    socket whose key a rotation has since superseded (the WS analog of Finding F1).
    A public key is not a secret; it never leaves the process.
    """

    __slots__ = ("loop", "queue", "sign_pub", "src_ip", "user_id", "ws")

    def __init__(
        self, user_id: str, src_ip: str, ws: WebSocket, sign_pub: str | None = None
    ):
        self.user_id = user_id
        self.src_ip = src_ip
        self.ws = ws
        self.sign_pub = sign_pub
        self.queue: asyncio.Queue = asyncio.Queue()
        # Constructed inside the accepted-socket coroutine, so a loop is running.
        self.loop = asyncio.get_running_loop()

    def enqueue(self, frame: dict) -> None:
        """Put a frame on this connection's outbound queue, event-loop-safely.

        If we are already on the connection's loop (the common in-process POST ->
        broadcast path) we enqueue directly; otherwise (e.g. a test thread, or a
        maintenance thread) we marshal onto the loop with `call_soon_threadsafe`.
        Never raises — a torn-down loop just drops the frame (the socket is gone).
        """
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            # No loop on THIS thread (e.g. a sync caller / test thread).
            running = None
        if running is self.loop:
            # Already on the connection's loop — enqueue directly.
            self.queue.put_nowait(frame)
            return
        try:
            self.loop.call_soon_threadsafe(self.queue.put_nowait, frame)
        except RuntimeError:
            # The loop is closed (connection torn down) — drop the frame.
            pass

    def close(self, code: int) -> None:
        """Close this socket with `code`, event-loop-safely (revocation path).

        Closing is async (`websocket.close` is a coroutine), so it must run ON the
        connection's own event loop — exactly like `enqueue`. If we are already on
        that loop we schedule the close task directly; otherwise we marshal the
        scheduling onto the loop with `call_soon_threadsafe`. Never raises — a
        torn-down loop just means the socket is already gone (nothing to close).
        """

        def _schedule() -> None:
            # Runs ON the connection's loop. Fire-and-forget the async close; the
            # serve-loop's disconnect-reader then completes and deregisters cleanly.
            self.loop.create_task(self._aclose(code))

        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is self.loop:
            _schedule()
            return
        try:
            self.loop.call_soon_threadsafe(_schedule)
        except RuntimeError:
            # The loop is closed (connection torn down) — nothing to close.
            pass

    async def _aclose(self, code: int) -> None:
        """Best-effort async close; swallow any error (the peer may already be gone)."""
        try:
            await self.ws.close(code=code)
        except Exception:
            pass


class ConnectionHub:
    """Tracks live authenticated WebSocket connections and fans envelopes out to
    the connected MEMBERS of a conversation only.

    Process-local by design (one relay process; a restart simply drops sockets and
    forces reconnects). Holds NO secrets — only the public binding (user id, source
    IP) and the live connection objects needed to push opaque envelopes.
    Membership is resolved against the fixed 2-DM allowlist passed at build time,
    so a broadcast can never reach a non-member.
    """

    def __init__(
        self,
        allowed_conversations: dict[str, tuple[str, str]],
        *,
        current_sign_pub: Callable[[str], str | None] | None = None,
    ):
        self._allowed = allowed_conversations
        # The live-revocation oracle (WS analog of Finding F1): given a user_id it
        # returns that user's CURRENTLY-pinned Ed25519 sign key (base64url), or None
        # if no identity exists. A socket whose captured `sign_pub` no longer equals
        # this is pinned to a SUPERSEDED key and is closed+removed instead of being
        # delivered to. Default = a function returning None: with no oracle wired the
        # re-check is skipped (a socket's `sign_pub` is then also None), preserving the
        # legacy "membership only" behaviour for any caller that does not inject it.
        self._current_sign_pub: Callable[[str], str | None] = (
            current_sign_pub if current_sign_pub is not None else (lambda _uid: None)
        )
        # Lock protecting _by_user and _per_ip across the asyncio loop and sync
        # REST threadpool threads (post_message -> broadcast_envelope).
        self._lock = threading.RLock()
        # user_id -> set of live connections for that user (a user may have several
        # devices). A user is "online" iff this set is non-empty.
        self._by_user: dict[str, set[_Connection]] = {}
        # source IP -> live connection count (for the per-IP rate limit).
        self._per_ip: dict[str, int] = {}

    # -- rate limiting ---------------------------------------------------------
    def ip_count(self, src_ip: str) -> int:
        """How many live connections this source IP currently holds."""
        with self._lock:
            return self._per_ip.get(src_ip, 0)

    def _reserve_ip(self, src_ip: str) -> None:
        self._per_ip[src_ip] = self._per_ip.get(src_ip, 0) + 1

    def _release_ip(self, src_ip: str) -> None:
        remaining = self._per_ip.get(src_ip, 0) - 1
        if remaining <= 0:
            self._per_ip.pop(src_ip, None)
        else:
            self._per_ip[src_ip] = remaining

    # -- registration ----------------------------------------------------------
    def add(self, conn: _Connection) -> None:
        """Register an ACCEPTED connection."""
        with self._lock:
            self._by_user.setdefault(conn.user_id, set()).add(conn)
            self._reserve_ip(conn.src_ip)

    def remove(self, conn: _Connection) -> None:
        """Deregister a connection (idempotent — safe to call more than once).

        Idempotency matters now that a connection can be removed TWICE for one
        socket: once eagerly by `broadcast_envelope` when it revokes a stale-key
        socket (WS analog of Finding F1), and again by the serve-loop's `finally`
        when that close completes. The per-IP release MUST be guarded on the
        connection actually having been present, so a second `remove` cannot
        double-decrement the rate-limit count (which would let an attacker's IP
        exceed `max_connections_per_ip`). Only the `remove` that truly deregisters
        the connection releases its IP slot."""
        with self._lock:
            socks = self._by_user.get(conn.user_id)
            was_present = socks is not None and conn in socks
            if socks is not None:
                socks.discard(conn)
                if not socks:
                    self._by_user.pop(conn.user_id, None)
            if was_present:
                self._release_ip(conn.src_ip)

    # -- presence --------------------------------------------------------------
    def is_online(self, user_id: str) -> bool:
        """True iff `user_id` has at least one live connection (the online dot)."""
        with self._lock:
            return bool(self._by_user.get(user_id))

    # -- fan-out ---------------------------------------------------------------
    def members_of(self, conv_id: str) -> tuple[str, str] | None:
        """The two members of an allowlisted conversation, or None if unknown."""
        return self._allowed.get(conv_id)

    def _is_stale(self, conn: _Connection) -> bool:
        """True iff `conn` is pinned to a sign key a rotation has since SUPERSEDED.

        WS analog of Finding F1: an already-accepted socket is otherwise filtered
        only by membership, so after the user's key rotation is confirmed (the
        pinned `identity.ed25519_pub` changed), the OLD socket would keep receiving
        pushes until it happens to disconnect. We re-derive the CURRENT pinned key
        and compare. Skipped when the socket captured no key (`sign_pub is None` —
        no oracle wired / legacy path): there is nothing to revoke against.
        """
        if conn.sign_pub is None:
            return False
        return conn.sign_pub != self._current_sign_pub(conn.user_id)

    def broadcast_envelope(self, conv_id: str, envelope: dict) -> int:
        """Enqueue one opaque envelope for every connected MEMBER of `conv_id`
        WHOSE pinned key is still current.

        Returns the number of connections the frame was enqueued for. A
        conversation NOT in the 2-DM allowlist (members None) reaches NO ONE — a
        non-member is never on the fan-out list (B8). The envelope is enqueued
        verbatim (ciphertext + signature only); nothing is decrypted or inspected.

        Live revocation (WS analog of Finding F1): BEFORE enqueuing to a member's
        connection we re-check its captured `sign_pub` against the CURRENT pinned
        key (`_is_stale`). A socket pinned to a key a rotation has superseded is NOT
        delivered to — instead it is CLOSED (1008 policy, scheduled on its own loop)
        and removed from the hub, so a revoked device stops receiving the
        conversation's envelopes immediately rather than at its next disconnect.

        Synchronous + event-loop-safe: each connection marshals the enqueue (and a
        close) onto its own loop, so the in-process message-POST path (or a test)
        can call this directly without being on a socket coroutine.
        """
        members = self.members_of(conv_id)
        if members is None:
            return 0
        frame = {"type": "message", "convId": conv_id, "envelope": envelope}
        enqueued = 0
        for user_id in members:
            with self._lock:
                conns = list(self._by_user.get(user_id, ()))
            for conn in conns:
                if self._is_stale(conn):
                    # Superseded key -> revoke this live socket. Close (on its own
                    # loop) + deregister; never enqueue the envelope to it.
                    conn.close(_CLOSE_POLICY)
                    self.remove(conn)
                    continue
                conn.enqueue(frame)
                enqueued += 1
        return enqueued

    def relay_typing(self, conv_id: str, sender_id: str) -> int:
        """Relay an EPHEMERAL "X is typing" signal to the OTHER member of `conv_id`.

        This is the only CLIENT->server frame the relay acts on. It is held to the
        SAME membership invariant as `broadcast_envelope` and adds NO new data
        surface:

          * AUTHZ (B8): `sender_id` MUST be one of the conversation's two members
            (looked up in the fixed 2-DM allowlist). A non-member's typing frame
            relays to NO ONE (returns 0) — a non-member can neither learn who is in
            a foreign conversation nor inject a signal into it.
          * EPHEMERAL + CONTENT-FREE: the only thing enqueued is
            `{"type":"typing","convId":<id>,"userId":<sender>}` — the typist's id +
            the conversation id, NEVER any message text, ciphertext, or key. Nothing
            is stored (no Db touch); a missed frame is simply lost (the client
            auto-clears its indicator on a short timeout).
          * OTHER-MEMBER ONLY: the frame is enqueued for the OTHER member's
            connections, never echoed back to the sender's own sockets.

        Returns the number of connections the frame was enqueued for (0 if the conv
        is unknown, the sender is not a member, or the other member has no live
        socket). Synchronous + event-loop-safe (reuses `_Connection.enqueue`), so it
        can be driven from the serve-loop's reader coroutine or a test directly.
        """
        members = self.members_of(conv_id)
        if members is None:
            return 0
        if sender_id not in members:
            # B8: a non-member cannot signal typing into a conversation it is not in.
            return 0
        other = members[1] if members[0] == sender_id else members[0]
        frame = {"type": "typing", "convId": conv_id, "userId": sender_id}
        enqueued = 0
        # Relay to the OTHER member only (never the sender). Staleness re-check mirrors
        # broadcast_envelope so a key-superseded socket is not signalled to.
        with self._lock:
            conns = list(self._by_user.get(other, ()))
        for conn in conns:
            if self._is_stale(conn):
                conn.close(_CLOSE_POLICY)
                self.remove(conn)
                continue
            conn.enqueue(frame)
            enqueued += 1
        return enqueued

    async def run_send_pump(self, conn: _Connection) -> None:
        """Drain a connection's outbound queue to its socket until it closes.

        Re-check staleness AFTER each dequeue — not only at enqueue
        (`broadcast_envelope`). There is a window between the enqueue-time
        staleness check and the actual send: a frame enqueued microseconds before
        a key rotation is CONFIRMED would otherwise still be drained here and
        delivered to the now-superseded socket. The WS analog of Finding F1 must
        therefore hold at the SEND boundary too — if the connection's pinned key
        has been superseded between enqueue and send, close (1008) + remove it and
        stop, never pushing a frame to a key a rotation has revoked. `remove` is
        idempotent, so the serve-loop's teardown `remove` is still safe afterward.
        """
        ws = conn.ws
        while True:
            frame = await conn.queue.get()
            if ws.application_state != WebSocketState.CONNECTED:
                return
            if self._is_stale(conn):
                # Pinned key superseded between enqueue and send -> revoke now.
                await conn._aclose(_CLOSE_POLICY)
                self.remove(conn)
                return
            await ws.send_json(frame)

    def _is_registered(self, conn: _Connection) -> bool:
        """True iff `conn` is still a live, registered connection in this hub.

        The keepalive pumper loops on this so the beat stops the instant the socket
        is deregistered (closed / revoked / torn down) — a removed connection never
        strands a forever-looping keepalive task."""
        with self._lock:
            socks = self._by_user.get(conn.user_id)
            return socks is not None and conn in socks

    async def run_keepalive_pumper(
        self, conn: _Connection, *, interval_s: float = DEFAULT_KEEPALIVE_INTERVAL_S
    ) -> None:
        """Enqueue a tiny `{"type":"ping"}` frame every `interval_s` while `conn` is
        live, so an idle socket keeps app-layer traffic flowing and never gets
        dropped by an intermediary's idle timeout (the observed ~20-60s churn).

        The ping is ENQUEUED (not sent directly), so the existing send-pump drains it
        — that reuses the pump's CONNECTED check + live-revocation re-check, so the
        keepalive never pushes to a torn-down or key-superseded socket. The loop ends
        as soon as the connection leaves the hub (`_is_registered` is False), so a
        closed socket never strands this task. Carries NO secrets (a constant frame);
        the client ignores unknown frame types, so no pong is required."""
        while self._is_registered(conn):
            await asyncio.sleep(interval_s)
            if not self._is_registered(conn):
                return
            conn.enqueue({"type": "ping"})


def build_ws(
    *,
    authenticate_ws_ticket: Callable[..., object],
    allowed_conversations: dict[str, tuple[str, str]],
    current_sign_pub: Callable[[str], str | None] | None = None,
    max_connections_per_ip: int = DEFAULT_MAX_CONNECTIONS_PER_IP,
    keepalive_interval_s: float = DEFAULT_KEEPALIVE_INTERVAL_S,
) -> tuple[APIRouter, ConnectionHub]:
    """Build the `/ws` push route + its `ConnectionHub`.

    `authenticate_ws_ticket` is the SHARED one-use-ticket authenticator exposed by
    `api.build_api` (Finding F5): it enforces the Origin/Fetch-Metadata guard (no
    X-SecureChat needed — a native browser WebSocket cannot send it), consumes a
    single-use `?ticket=` token bound to {session, user, src_ip, origin}, and
    resolves it through the SAME session/identity gate the REST path uses. It
    returns the authenticated `_Session` (we read `.user_id` and `.sign_pub`) or
    raises `HandshakeError`. `allowed_conversations` is the fixed 2-DM allowlist
    used to resolve membership for fan-out.

    `current_sign_pub(user_id) -> str | None` is the LIVE-REVOCATION oracle (the WS
    analog of Finding F1): it returns the user's CURRENTLY-pinned Ed25519 sign key
    (base64url) — wired from the app factory as `db.get_identity(user_id)
    ["ed25519_pub"]` (None if no identity). The hub captures each connection's pinned
    key at accept time (`sess.sign_pub`) and re-checks it against this on every
    fan-out; a socket pinned to a key a rotation has since CONFIRMED-superseded is
    closed + removed rather than delivered to, so a rotation revokes live sockets too
    — not just future REST sessions. If omitted, the re-check is a no-op (legacy
    membership-only behaviour). Returns (router, hub) so a caller (the app factory /
    tests) can drive `hub.broadcast_envelope(...)` from the message path.
    """
    router = APIRouter()
    hub = ConnectionHub(allowed_conversations, current_sign_pub=current_sign_pub)

    def _src_ip(ws: WebSocket) -> str | None:
        client = ws.client
        if client is None or not client.host:
            return None
        return client.host

    @router.websocket("/ws")
    async def ws_endpoint(websocket: WebSocket):
        """Authenticate BEFORE accept, then stream pushed envelopes to a member.

        Order (fail closed, nothing accepted until authorized):
          1. Resolve the source IP + read the origin headers + the one-use `?ticket=`
             token (Finding F5 — a native browser WebSocket cannot set a custom
             header, so the session token is NOT accepted on this path; a ticket is).
          2. Run the SHARED ticket gate. On ANY failure we `close()` WITHOUT
             `accept()` — the peer never gets an open socket (B4). It enforces the
             Origin/Fetch-Metadata signals (without the X-SecureChat header),
             consumes the single-use ticket, re-checks its src_ip/origin binding,
             and resolves the bound session through the same session/identity gate.
          3. Enforce the per-IP connection rate limit (close before accept).
          4. accept(), register in the hub, send the presence frame, then run two
             concurrent tasks — drain the outbound queue to the socket, and read
             for the client disconnect — until either completes; then clean up.
        """
        src_ip = _src_ip(websocket)
        # F5: the WS path authenticates with a one-use `?ticket=` token only. The
        # native WebSocket API cannot set a custom request header, and putting the
        # session token in the query risks access-log leakage — so the session token
        # is no longer accepted here.
        ticket = websocket.query_params.get("ticket")

        # (2) Shared ticket gate — authenticate BEFORE accept.
        try:
            sess = authenticate_ws_ticket(
                src_ip=src_ip,
                origin=websocket.headers.get("origin"),
                sec_fetch_site=websocket.headers.get("sec-fetch-site"),
                ticket=ticket,
            )
        except HandshakeError:
            # Reject the upgrade WITHOUT accepting — generic close, no detail.
            await websocket.close(code=_CLOSE_POLICY)
            return

        user_id = sess.user_id
        # Capture the PINNED sign key this socket authenticated under (WS analog of
        # Finding F1). The hub re-checks it against the current pinned key on every
        # fan-out and revokes the socket if a confirmed rotation has superseded it.
        sign_pub = getattr(sess, "sign_pub", None)

        # (3) Per-IP connection rate limit — refuse the excess before accept.
        if src_ip is None or hub.ip_count(src_ip) >= max_connections_per_ip:
            await websocket.close(code=_CLOSE_RATE_LIMITED)
            return

        # (4) Authorized: accept, register, announce presence, then serve.
        await websocket.accept()
        conn = _Connection(user_id, src_ip, websocket, sign_pub=sign_pub)
        hub.add(conn)
        try:
            await websocket.send_json(
                {"type": "presence", "userId": user_id, "online": True}
            )
            await _serve(websocket, conn)
        finally:
            hub.remove(conn)

    async def _serve(websocket: WebSocket, conn: _Connection) -> None:
        """Run the send-pump, the disconnect-reader, and the keepalive pumper until
        one finishes.

        The send-pump awaits the connection's queue and writes each frame to the
        socket. The reader awaits client frames purely to surface a disconnect
        (the relay is push-only in v1 — client frames carry no action). The
        keepalive pumper periodically enqueues a `{"type":"ping"}` frame so an idle
        socket keeps app-layer traffic flowing and is not dropped by an
        intermediary's idle timeout (the observed ~20-60s churn). When ANY task ends
        (client closed, a send failed, or a revocation), we cancel the others and
        return so the caller can deregister the connection.
        """
        pump = asyncio.ensure_future(hub.run_send_pump(conn))
        reader = asyncio.ensure_future(_disconnect_reader(websocket, conn))
        keepalive = asyncio.ensure_future(
            hub.run_keepalive_pumper(conn, interval_s=keepalive_interval_s)
        )
        tasks = (pump, reader, keepalive)
        try:
            done, pending = await asyncio.wait(
                set(tasks), return_when=asyncio.FIRST_COMPLETED
            )
        finally:
            for task in tasks:
                if not task.done():
                    task.cancel()
            # Drain cancellations so they don't surface as warnings.
            for task in tasks:
                try:
                    await task
                except (asyncio.CancelledError, Exception):
                    pass

    async def _disconnect_reader(websocket: WebSocket, conn: _Connection) -> None:
        """Block on client frames; return on disconnect.

        The relay acts on EXACTLY ONE client frame type — an ephemeral typing
        signal `{"type":"typing","convId":"<id>"}` — which is relayed (membership-
        checked) to the OTHER member via `hub.relay_typing`. EVERY OTHER client
        frame is a forward-compatible no-op: a binary frame, a malformed-JSON text
        frame, a JSON object of an unknown `type`, or a `typing` frame with a missing
        / wrong-typed `convId` is DISCARDED and the socket stays open. Only a real
        disconnect ends the loop.

        Why the RAW ASGI message (not `receive_text()`): `receive_text()` raises on a
        binary frame (the message carries `bytes`, not `text`), which would tear down
        the member's live push socket. We read `websocket.receive()` and only ever
        parse a TEXT frame; a binary frame is ignored without parsing.

        SECURITY: the typing relay carries NO message content (only the typist's
        userId + the convId), is never stored, and is membership-gated EXACTLY like
        envelope fan-out (a non-member's typing frame relays to no one). Parsing is
        fully defensive — any error is swallowed and the socket survives, so a
        garbage frame can never crash the serve loop or drop the push socket."""
        try:
            while True:
                message = await websocket.receive()
                if message.get("type") == "websocket.disconnect":
                    return
                # Only a TEXT frame can be a typing signal; a binary frame (only a
                # 'bytes' key) is ignored without parsing.
                text = message.get("text")
                if not isinstance(text, str):
                    continue
                _maybe_relay_typing(conn, text)
        except WebSocketDisconnect:
            return

    def _maybe_relay_typing(conn: _Connection, text: str) -> None:
        """Parse ONE client text frame and, iff it is a well-formed typing signal,
        relay it (membership-checked) to the other member. Any other frame — bad
        JSON, a non-object, an unknown type, or a missing/wrong-typed convId — is a
        silent no-op. Never raises (a parse error is swallowed so the socket survives).
        """
        try:
            frame = json.loads(text)
        except (ValueError, TypeError):
            return  # malformed JSON — forward-compatible no-op
        if not isinstance(frame, dict):
            return
        if frame.get("type") != "typing":
            return  # unknown client frame type — ignored
        conv_id = frame.get("convId")
        if not isinstance(conv_id, str) or not conv_id:
            return  # missing / wrong-typed convId — ignored
        # Membership is enforced inside relay_typing (the sender must be a member of
        # conv_id); a non-member or unknown conv relays to no one.
        hub.relay_typing(conv_id, conn.user_id)

    return router, hub
