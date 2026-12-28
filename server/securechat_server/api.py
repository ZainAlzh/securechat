"""Membership-enforced REST API for the SecureChat blind relay (Task 2.5, spec §7).

This is the INTEGRATION layer: it wires together the three independent gates built
in Tasks 2.2-2.4 and exposes the spec §7 routes.

  * Task 2.2 (`identity_auth.resolve_account`) — maps the connecting Tailscale
    source IP to a SecureChat account, rejecting loopback / LAN / self origins.
  * Task 2.3 (`challenge.ChallengeStore`) — an Ed25519 possession challenge that
    proves the browser holds the account's PINNED sign key.
  * Task 2.4 (`origin_guard.check_origin`) — the same-origin / Fetch-Metadata
    CSRF gate on every state-changing route.

AUTH GATES EVERYTHING (amendment B4). The routes that do not require a verified
Ed25519 session are the challenge-ISSUE endpoint (`POST /auth/challenge`) and the
returning-login wrapped-blob bootstrap (`GET /identity/bootstrap`) — and BOTH
still require a resolved tailnet identity + the origin guard, derive the user
STRICTLY from the source IP (never a request-supplied id), and are rate-limited.
The bootstrap route exists to break the returning/roaming-login chicken-and-egg
(you need the wrapped blob to unwrap the key that signs the challenge); it only
ever returns the resolved user's OWN passphrase-encrypted blob (useless without
the passphrase). Everything else (`/me`, `/identity/init|rotate|me/wrapped`,
`/contacts`, messages) requires a session that has answered the Ed25519 challenge,
and re-checks the source IP + login on EVERY request (the session is re-bound to
the resolved account each time).

AUTHZ HARDENING (amendment B8):
  * `sender` is derived from the AUTHENTICATED SESSION, never the request body.
  * the canonical conv id is validated against the hub-and-spoke DM allowlist
    derived from `identity_map` (sorted pairs `owner<->member`, e.g. `alice|bob`,
    `alice|carol`); member<->member DMs are rejected.
  * the posted envelope's `sealed` recipient set must EXACTLY equal the two
    conversation members.

KEY HISTORY / ROTATION (amendment B9 / Task 2.5b, spec C3/H4): `identity/init`
pins the first key once (then locked); `identity/rotate` requires an OLD-key
signature and lands as PENDING-REVERIFY, which BLOCKS the account's sends until
the new key is confirmed out of band.

Discipline (blind relay): no plaintext / keys / passphrase is ever read, stored
beyond the opaque blobs, or logged. Pydantic request models use `extra='forbid'`
(B11). All DB access is parameterized (in `db.py`). Rejections are generic.
"""

from __future__ import annotations

import base64
import secrets
import sqlite3
import threading
import time
from collections.abc import Callable

import nacl.encoding
import nacl.hash
from fastapi import APIRouter, Header, HTTPException, Request
from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey
from pydantic import BaseModel, ConfigDict

from .challenge import ChallengeError, ChallengeStore
from .db import Db, NotAMember, SendBlocked
from .identity_auth import AuthError, default_whois, resolve_account
from .origin_guard import OriginError, check_origin
from .wire_b64 import decode_wire, encode_wire, is_wire_b64

__all__ = ["HandshakeError", "build_api", "derive_conversations"]


class HandshakeError(Exception):
    """Raised by the framework-agnostic session authenticator when a request
    cannot be granted an authenticated session.

    Covers every B4 failure path: a rejected origin / Fetch-Metadata signal, an
    unresolvable Tailscale identity, a missing / unknown / expired / drifted
    session token, or an unverified session. It deliberately carries no detail
    that distinguishes the cause. The REST layer maps it to a generic
    HTTP 401/403; the WebSocket layer (Task 2.7) maps it to a CLOSE before
    `accept()` (authenticate-before-accept). `status` lets the REST mapping
    preserve the existing 401-vs-403 split (origin failures stayed 403).
    """

    def __init__(self, message: str = "unauthorized", *, status: int = 401):
        super().__init__(message)
        self.status = status

def derive_conversations(identity_map: dict[str, dict]) -> dict[str, tuple[str, str]]:
    """Derive the hub-and-spoke 1:1 DM allowlist from `identity_map`.

    Pairs each `role == "owner"` account with each non-owner member using canonical
    lexicographically sorted conversation IDs (`f"{a}|{b}"`). Member-to-member DMs
    are never generated.
    """
    owners: list[str] = []
    members: list[str] = []
    for entry in identity_map.values():
        if not isinstance(entry, dict):
            continue
        uid = entry.get("userId")
        role = entry.get("role")
        if not isinstance(uid, str) or not uid:
            continue
        if role == "owner":
            if uid not in owners:
                owners.append(uid)
        elif uid not in members:
            members.append(uid)
    out: dict[str, tuple[str, str]] = {}
    for owner in owners:
        for member in members:
            if owner == member:
                continue
            a, b = sorted((owner, member))
            out[f"{a}|{b}"] = (a, b)
    return out

# The header the browser echoes back to identify its server-side session. The
# session id itself is a server-minted random token (never an identity value).
_SESSION_HEADER = "X-SecureChat-Session"


# --------------------------------------------------------------------------- #
# Pydantic request models (extra='forbid' — amendment B11)                     #
# --------------------------------------------------------------------------- #
class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class PublicBundleIn(_Strict):
    userId: str
    boxPub: str
    signPub: str
    keyId: str


class WrappedKeysIn(_Strict):
    userId: str
    kdfSalt: str
    kdfOps: int
    kdfMem: int
    kdfAlg: int
    nonce: str
    ciphertext: str


class IdentityInitIn(_Strict):
    bundle: PublicBundleIn
    wrapped: WrappedKeysIn


class IdentityRotateIn(_Strict):
    bundle: PublicBundleIn
    wrapped: WrappedKeysIn
    # An Ed25519 signature, by the user's OLD (currently-pinned) key, over the
    # NEW keyId bytes — proves the rotation came from the previous identity holder
    # and not a server-side key swap (spec C3/H4).
    oldKeySignature: str


class EnvelopeIn(_Strict):
    v: int
    convId: str
    msgId: str
    senderId: str
    senderKeyId: str
    seq: int
    sealed: dict[str, str]
    signature: str


class PostMessageIn(_Strict):
    envelope: EnvelopeIn


class ChallengeVerifyIn(_Strict):
    signature: str
    signPub: str


# --------------------------------------------------------------------------- #
# Server-side session (set only after a verified Ed25519 challenge)            #
# --------------------------------------------------------------------------- #
class _Session:
    """Minimal authenticated-session record. Holds NO secrets — only the public
    binding (account, login, source IP, pinned sign key) needed to re-check each
    request. The session id is an opaque random token, never an identity value.

    Lifetimes (Finding 2 — the `sessions` dict must not grow without bound):
      * `created_at` — when the session was minted (challenge issue).
      * `last_seen`  — refreshed on each successful authenticated use; an IDLE
        gap longer than the session TTL expires the session.
      * a never-verified (challenge-only) session is also pruned once it is older
        than the challenge TTL, so unanswered challenges cannot accumulate.
    """

    __slots__ = (
        "created_at",
        "last_seen",
        "login",
        "role",
        "session_id",
        "sign_pub",
        "src_ip",
        "user_id",
        "verified",
    )

    def __init__(
        self, session_id: str, user_id: str, role: str, login: str, src_ip: str, now: float
    ):
        self.session_id = session_id
        self.user_id = user_id
        self.role = role
        self.login = login
        self.src_ip = src_ip
        self.sign_pub: str | None = None  # the account's pinned Ed25519 pub (set at init)
        self.verified = False
        self.created_at = now
        self.last_seen = now


class _WsTicket:
    """A short-lived, single-use WebSocket auth ticket (Finding F5).

    Holds NO secrets — only the public binding (the session it was minted under,
    the resolved user, the source IP, and the origin) plus an absolute expiry. The
    WS handshake consumes the ticket (delete-on-use) and re-checks that the
    handshake's source IP + origin still match this binding before resolving the
    bound session through the SAME session/identity gate the REST layer uses.
    """

    __slots__ = ("expiry", "origin", "session_id", "src_ip", "token", "user_id")

    def __init__(
        self,
        token: str,
        session_id: str,
        user_id: str,
        src_ip: str,
        origin: str,
        expiry: float,
    ):
        self.token = token
        self.session_id = session_id
        self.user_id = user_id
        self.src_ip = src_ip
        self.origin = origin
        self.expiry = expiry


def _client_ip(request: Request) -> str:
    """The connecting source IP. NEVER trust X-Forwarded-For (M4) — read it from
    the actual transport. Fail closed if it is somehow absent."""
    client = request.client
    if client is None or not client.host:
        raise HTTPException(status_code=401, detail="unauthorized")
    return client.host


def build_api(
    *,
    db: Db,
    challenge_store: ChallengeStore,
    expected_origin: str,
    identity_map: dict,
    allowed_conversations: dict[str, tuple[str, str]] | None = None,
    whois: Callable[[str], dict] = default_whois,
    self_ips: set[str] | None = None,
    session_ttl_s: float = 1800.0,
    ws_ticket_ttl_s: float = 30.0,
    time_fn: Callable[[], float] = time.time,
    on_message: Callable[[str, dict], object] | None = None,
    bootstrap_rate_max: int = 30,
    bootstrap_rate_window_s: float = 60.0,
) -> APIRouter:
    """Build the membership API router, wired to the given collaborators.

    `identity_map` maps tailnet login -> {userId, role}. `whois`/`self_ips` are
    injectable so tests can supply a fake whois + the server's own tailnet IP.

    `session_ttl_s` bounds an authenticated session's IDLE lifetime; a session is
    dropped once it has been unused for that long (Finding 2 — the in-process
    `sessions` table must not grow without bound and a leaked token must not be
    reusable forever). `time_fn` is the injectable clock used for all session
    timing so tests can advance time deterministically.

    `on_message(conv_id, envelope)` is an OPTIONAL live-push callback (Task 2.8):
    after a message is durably inserted, the API calls it with the conversation id
    and the SAME opaque envelope so connected WebSocket members get the new
    ciphertext live. It is injected (not imported) so the API never depends on the
    WS layer (no circular import) and so persistence never depends on a live socket
    — the callback runs AFTER the commit, and any error pushing is swallowed (a
    failed live-push must never fail a successfully-stored message). The factory
    (`app.create_app`) supplies `hub.broadcast_envelope`; tests may omit it.
    """
    router = APIRouter()
    self_ips = self_ips or set()
    allowed_convs = (
        dict(allowed_conversations)
        if allowed_conversations is not None
        else derive_conversations(identity_map)
    )
    router.allowed_conversations = allowed_convs  # type: ignore[attr-defined]
    sessions: dict[str, _Session] = {}
    # Expose the session table for test introspection (Finding 2). This is a
    # per-router dict — never shared — so it is safe to attach here.
    router.sessions = sessions  # type: ignore[attr-defined]
    # F5: one-use WebSocket tickets. The native browser WebSocket API cannot set a
    # custom request header, and putting the session token in `?session=` risks it
    # leaking into access logs. Instead an AUTHENTICATED REST route mints a
    # short-lived, SINGLE-USE ticket bound to {session_id, user_id, src_ip, origin};
    # the WS handshake consumes it. The store is in-process (one relay process) and
    # pruned on each mint (mirroring the session/challenge sweeps) so it stays
    # bounded with no background task. Holds NO secrets — only the public binding.
    ws_tickets: dict[str, _WsTicket] = {}
    router.ws_tickets = ws_tickets  # type: ignore[attr-defined] (test introspection)
    # Pre-auth bootstrap rate limiter (per source IP). `GET /identity/bootstrap` is
    # the one READ route that does NOT require a verified Ed25519 session (it is how
    # a returning/roaming browser gets the passphrase-wrapped blob it needs to sign
    # the challenge). Because it is reachable before the possession proof, we cap it
    # per TRANSPORT source IP (applied BEFORE the whois resolve, so it also bounds the
    # whois subprocess rate) with a fixed-window counter: at most
    # `bootstrap_rate_max` hits per `bootstrap_rate_window_s`. The map is swept on
    # each call (drop windows that have rolled over) so it stays bounded with no
    # background task, mirroring the session/ticket sweeps. It holds NO identity
    # values or blob bytes — only {src_ip: (window_start, count)} — so it is safe to
    # keep in process. (The challenge-issue route is the other pre-auth route; the
    # session/challenge stores already bound its growth.)
    bootstrap_hits: dict[str, list[float]] = {}  # src_ip -> [window_start, count]
    router.bootstrap_hits = bootstrap_hits  # type: ignore[attr-defined] (test introspection)
    # Per-IP gate for the OTHER pre-auth route (POST /auth/challenge) — its own counter
    # so the two pre-auth routes do not borrow each other's budget. Same shape; holds
    # only {src_ip: [window_start, count]} (Codex finding — that route spawns `tailscale
    # whois` and accreted session/challenge state with no throttle).
    challenge_hits: dict[str, list[float]] = {}
    router.challenge_hits = challenge_hits  # type: ignore[attr-defined] (test introspection)
    # Guards the in-process rate-limit counters' sweep + read-modify-write against the
    # SYNC route threadpool (anyio runs sync `def` routes concurrently across threads).
    # A single, never-nested lock held only over a tiny non-blocking critical section
    # (no whois / no DB / no await inside) — so it cannot deadlock or stall the path.
    _tables_lock = threading.Lock()
    # Unverified (challenge-only) sessions are pruned once older than the
    # challenge TTL: an issued nonce is dead after that, so the half-open session
    # serves no purpose and must not accumulate. Read the TTL via the public
    # property (not the private field).
    challenge_ttl_s = getattr(challenge_store, "ttl_s", 120.0)

    # ----- shared helpers ----------------------------------------------------
    def _session_expired(sess: _Session, now: float) -> bool:
        """True if this session should be evicted (Finding 2).

        A VERIFIED session expires after `session_ttl_s` of IDLE time (measured
        from its last successful use). An UNVERIFIED (challenge-only) session
        expires once it is older than the challenge TTL — the issued nonce is dead
        by then, so the half-open session is useless and must not linger.
        """
        if sess.verified:
            return (now - sess.last_seen) >= session_ttl_s
        return (now - sess.created_at) >= challenge_ttl_s

    def _prune_sessions(now: float) -> None:
        with _tables_lock:
            stale = [sid for sid, s in list(sessions.items()) if _session_expired(s, now)]
            for sid in stale:
                sessions.pop(sid, None)

    def _prune_ws_tickets(now: float) -> None:
        with _tables_lock:
            stale = [tok for tok, t in list(ws_tickets.items()) if now >= t.expiry]
            for tok in stale:
                ws_tickets.pop(tok, None)

    def _rate_ok(
        hits: dict[str, list[float]],
        src_ip: str,
        now: float,
        window_s: float,
        max_n: int,
    ) -> bool:
        """Fixed-window per-IP rate gate — the shared logic behind BOTH pre-auth routes
        (`GET /identity/bootstrap` and `POST /auth/challenge`), each with its own `hits`
        map. Returns True (recording the hit) while the caller is under the cap for the
        current window; False once the cap is reached. Keyed by the TRANSPORT source IP
        (read off the socket — never X-Forwarded-For), so one IP cannot inflate another.

        Held under `_tables_lock`: the sync routes run in the anyio worker THREADPOOL
        (concurrent across threads), so the sweep + read-modify-write counter must be
        atomic — otherwise two same-IP hits could lose an increment (overshoot the cap)
        or the sweep could iterate the dict while another thread inserts. The critical
        section is tiny and does NO blocking work (no whois / no DB / no await), so the
        lock is never held long and cannot deadlock. Also snapshot-swept (`list(...)`)
        as belt-and-suspenders. Stores ONLY {src_ip: [window_start, count]}."""
        with _tables_lock:
            for ip in [
                ip for ip, entry in list(hits.items()) if now - entry[0] >= window_s
            ]:
                hits.pop(ip, None)
            entry = hits.get(src_ip)
            if entry is None or now - entry[0] >= window_s:
                hits[src_ip] = [now, 1.0]
                return True
            if entry[1] >= max_n:
                return False
            entry[1] += 1.0
            return True

    def _bootstrap_rate_ok(src_ip: str, now: float) -> bool:
        """Pre-auth gate for `GET /identity/bootstrap`, applied BEFORE the whois resolve
        so it also bounds the whois subprocess rate."""
        return _rate_ok(bootstrap_hits, src_ip, now, bootstrap_rate_window_s, bootstrap_rate_max)

    def _challenge_rate_ok(src_ip: str, now: float) -> bool:
        """Pre-auth gate for `POST /auth/challenge` — the OTHER pre-auth, whois-spawning
        route (Codex finding: previously un-throttled while its sibling was gated). Same
        fixed-window posture/knobs, its own per-IP counter so the two routes do not
        borrow each other's budget."""
        return _rate_ok(challenge_hits, src_ip, now, bootstrap_rate_window_s, bootstrap_rate_max)

    def _resolve(request: Request) -> dict:
        """Resolve the connecting IP to an account (Task 2.2). 401 on any failure."""
        src_ip = _client_ip(request)
        try:
            return resolve_account(src_ip, identity_map, whois=whois, self_ips=self_ips)
        except AuthError:
            # Generic 401 — never echo which check failed or any identity value.
            raise HTTPException(status_code=401, detail="unauthorized") from None

    def _enforce_origin(request: Request) -> None:
        """Apply the same-origin / Fetch-Metadata CSRF gate (Task 2.4). 403 on fail."""
        try:
            check_origin(
                method=request.method,
                expected_origin=expected_origin,
                origin=request.headers.get("origin"),
                sec_fetch_site=request.headers.get("sec-fetch-site"),
                x_securechat=request.headers.get("x-securechat"),
                # Tolerate a MISSING Sec-Fetch-Site (some browsers/proxies — e.g. older
                # Safari — omit it), but STILL reject a present cross-site/same-site
                # value. The load-bearing CSRF defenses remain REQUIRED: the custom
                # X-SecureChat header (a cross-origin simple request can't set it) AND
                # the exact-Origin match. Dropping only the missing-Sec-Fetch hard-fail
                # opens no CSRF hole and restores real-browser compatibility.
                require_sec_fetch_site=False,
            )
        except OriginError:
            raise HTTPException(status_code=403, detail="forbidden") from None

    def _validate_session(
        *, session_id: str | None, src_ip: str, account: dict, now: float
    ) -> _Session:
        """The SHARED session/identity gate: validate a session token against an
        already-resolved `account` + `src_ip`. Raises `HandshakeError` on any
        failure; returns the verified `_Session` (idle timer refreshed) on success.

        This is the SINGLE source of the session-auth logic. Both the header path
        (`_authenticate_handshake`, used by REST + the blob router) and the WS
        ticket path (`authenticate_ws_ticket`, F5) call it, so the session checks
        — expiry, re-bind to account+login+src_ip, and the Finding-F1 stale-key
        eviction — can never diverge between the two entry points.
        """
        if not session_id:
            raise HandshakeError("unauthorized", status=401)
        with _tables_lock:
            sess = sessions.get(session_id)
            if sess is not None and _session_expired(sess, now):
                sessions.pop(session_id, None)
                sess = None
        if sess is None or not sess.verified:
            raise HandshakeError("unauthorized", status=401)
        if (
            sess.user_id != account.get("userId")
            or sess.login != account.get("login")
            or sess.src_ip != src_ip
        ):
            raise HandshakeError("unauthorized", status=401)
        if sess.sign_pub is not None:
            stored = db.get_identity(sess.user_id)
            if stored is not None and sess.sign_pub != stored["ed25519_pub"]:
                with _tables_lock:
                    sessions.pop(session_id, None)
                raise HandshakeError("unauthorized", status=401)
        sess.last_seen = now
        return sess

    def _authenticate_handshake(
        *,
        method: str,
        src_ip: str | None,
        origin: str | None,
        sec_fetch_site: str | None,
        x_securechat: str | None,
        session_id: str | None,
    ) -> _Session:
        """The full B4 gate, framework-agnostic, for every non-challenge-issue
        entry point that authenticates by the SESSION HEADER — every REST route
        (Task 2.5) and the blob router (Task 2.6).

        It applies the origin / Fetch-Metadata guard (incl. the X-SecureChat custom
        header) for the given `method`, re-resolves the source IP -> account, and
        runs the shared session/identity gate (`_validate_session`). Raises
        `HandshakeError` (never an HTTPException) so a non-HTTP caller can map it to
        a CLOSE-before-accept; the REST layer wraps it back into HTTP 401/403.

        NOTE (F5): the WS handshake no longer calls this — a native browser
        WebSocket cannot send the X-SecureChat header. The WS path uses
        `authenticate_ws_ticket` (a one-use ticket) instead, but BOTH funnel into
        the same `_validate_session` so the session checks never diverge.
        """
        # 1. Origin guard (cross-site CSRF / handshake gate) — full check incl. the
        #    custom header (this path is for callers that CAN send it).
        try:
            check_origin(
                method=method,
                expected_origin=expected_origin,
                origin=origin,
                sec_fetch_site=sec_fetch_site,
                x_securechat=x_securechat,
                # Tolerate a MISSING Sec-Fetch-Site (older Safari / some proxies omit
                # it); a PRESENT cross-site value is still rejected, and the custom
                # X-SecureChat header + exact-Origin match remain required (the real
                # CSRF defenses). See _enforce_origin for the rationale.
                require_sec_fetch_site=False,
            )
        except OriginError:
            raise HandshakeError("forbidden", status=403) from None

        # 2. Re-resolve the connecting IP -> account on EVERY request (B4).
        if not src_ip:
            raise HandshakeError("unauthorized", status=401)
        try:
            account = resolve_account(
                src_ip, identity_map, whois=whois, self_ips=self_ips
            )
        except AuthError:
            raise HandshakeError("unauthorized", status=401) from None

        # 3. Shared session/identity gate.
        return _validate_session(
            session_id=session_id, src_ip=src_ip, account=account, now=time_fn()
        )

    def authenticate_ws_ticket(
        *,
        src_ip: str | None,
        origin: str | None,
        sec_fetch_site: str | None,
        ticket: str | None,
    ) -> _Session:
        """Authenticate a WebSocket UPGRADE with a one-use ticket (Finding F5).

        The browser cannot set the X-SecureChat custom header on a native
        WebSocket, so the WS path does NOT require it. It STILL enforces the
        Origin + Fetch-Metadata same-origin signals (a hostile cross-origin page
        must not be able to open the socket), then:

          1. resolves the source IP -> account (B4),
          2. consumes the ticket (single-use; delete-on-lookup) and rejects it if
             absent / expired,
          3. re-checks the ticket's bound src_ip + origin against THIS handshake,
          4. resolves the ticket's bound session through the SHARED session gate
             (`_validate_session`) — so the verified-session, re-bind, and
             Finding-F1 stale-key checks are identical to the REST path.

        Raises `HandshakeError` (mapped by the WS layer to a CLOSE before accept).
        """
        # 1. Origin guard, with the two WS-only relaxations (a native browser
        #    WebSocket cannot send the X-SecureChat custom header, and — empirically —
        #    Chrome does NOT always send Sec-Fetch-Site on the WS upgrade). We relax
        #    ONLY the custom-header REQUIREMENT and the Sec-Fetch-Site REQUIREMENT; a
        #    PRESENT-but-cross-site Sec-Fetch-Site is still rejected, and the EXACT
        #    Origin match is still enforced. The one-use ticket below (mintable only
        #    over the FULLY-gated REST route) is the WS path's real possession proof,
        #    so these relaxations do not open a CSRF hole.
        try:
            check_origin(
                method="POST",  # force the state-changing (non-safe) path
                expected_origin=expected_origin,
                origin=origin,
                sec_fetch_site=sec_fetch_site,
                x_securechat=None,
                require_custom_header=False,
                require_sec_fetch_site=False,
            )
        except OriginError:
            raise HandshakeError("forbidden", status=403) from None

        # 2. Resolve the connecting IP -> account (B4).
        if not src_ip:
            raise HandshakeError("unauthorized", status=401)
        try:
            account = resolve_account(
                src_ip, identity_map, whois=whois, self_ips=self_ips
            )
        except AuthError:
            raise HandshakeError("unauthorized", status=401) from None

        # 3. Consume the ticket (single-use) and validate it.
        if not ticket:
            raise HandshakeError("unauthorized", status=401)
        now = time_fn()
        with _tables_lock:
            tkt = ws_tickets.pop(ticket, None)  # delete-on-use -> single-use
        if tkt is None or now >= tkt.expiry:
            raise HandshakeError("unauthorized", status=401)
        # 4. The ticket binds {session, user, src_ip, origin}: the handshake's
        #    src_ip + origin must match the binding (and the resolved account too).
        if (
            tkt.src_ip != src_ip
            or tkt.origin != origin
            or tkt.user_id != account.get("userId")
        ):
            raise HandshakeError("unauthorized", status=401)

        # 5. Resolve the ticket's bound session through the SHARED gate.
        return _validate_session(
            session_id=tkt.session_id, src_ip=src_ip, account=account, now=now
        )

    def _require_session(request: Request) -> _Session:
        """The full B4 gate for every non-challenge-issue REST route.

        Thin HTTP adapter over `_authenticate_handshake`: it pulls the source IP +
        origin headers + session token off the `Request`, runs the shared gate,
        and maps a rejection to the existing generic HTTP 401/403.
        """
        try:
            return _authenticate_handshake(
                method=request.method,
                src_ip=_client_ip(request),
                origin=request.headers.get("origin"),
                sec_fetch_site=request.headers.get("sec-fetch-site"),
                x_securechat=request.headers.get("x-securechat"),
                session_id=request.headers.get(_SESSION_HEADER),
            )
        except HandshakeError as exc:
            raise HTTPException(status_code=exc.status, detail=str(exc)) from None

    # ----- auth: challenge issue (the ONLY route auth does not gate) ----------
    @router.post("/auth/challenge")
    def issue_challenge(request: Request):
        """Mint a per-session Ed25519 challenge bound to the resolved identity (B4).

        Still requires a resolved tailnet identity + the origin guard; it just
        does not require a *prior* verified session (it is how you get one).
        """
        _enforce_origin(request)
        # Per-IP rate gate BEFORE _resolve (which spawns `tailscale whois`): bounds the
        # whois subprocess + session/challenge accretion rate for this pre-auth route,
        # mirroring the sibling /identity/bootstrap. 429 over the cap. (Codex finding.)
        src_ip = _client_ip(request)
        if not _challenge_rate_ok(src_ip, time_fn()):
            raise HTTPException(status_code=429, detail="rate limited")
        account = _resolve(request)
        now = time_fn()
        # Evict expired sessions AND abandoned challenges on every issue so neither
        # in-process table grows without bound (Finding 2 — no background sweeper).
        _prune_sessions(now)
        challenge_store.prune_expired(now)
        session_id = secrets.token_urlsafe(32)
        sess = _Session(
            session_id=session_id,
            user_id=account["userId"],
            role=account.get("role", ""),
            login=account.get("login", ""),
            src_ip=src_ip,
            now=now,
        )
        with _tables_lock:
            sessions[session_id] = sess
        ch = challenge_store.issue(
            session_id,
            user_id=sess.user_id,
            login=sess.login,
            src_ip=src_ip,
            origin=expected_origin,
        )
        return {
            "sessionId": session_id,
            # The client decodes this with base64url-no-padding and signs the RAW
            # nonce bytes; verify decodes the same bytes (challenge stores ch.nonce
            # raw, so the round-trip is byte-identical). Encode with the wire helper.
            "nonce": encode_wire(ch.nonce),
        }

    # ----- auth: challenge verify -------------------------------------------
    @router.post("/auth/verify")
    def verify_challenge(
        request: Request,
        body: ChallengeVerifyIn,
        x_session: str | None = Header(default=None, alias=_SESSION_HEADER),
    ):
        """Verify the signed nonce; on success mark the session authenticated.

        The signature must be by the account's PINNED sign key. For a first login
        the account may not have an init'd identity yet, in which case the key is
        pinned-on-first-use from the verify body (the same key the browser will
        post in `identity/init`); for an existing account the pinned key MUST
        match the stored one (a server cannot accept a different sign key).
        """
        _enforce_origin(request)
        account = _resolve(request)
        if not x_session:
            raise HTTPException(status_code=401, detail="unauthorized")
        now = time_fn()
        with _tables_lock:
            sess = sessions.get(x_session)
            if sess is not None and _session_expired(sess, now):
                sessions.pop(x_session, None)
                sess = None
        if sess is None or sess.user_id != account["userId"] or sess.src_ip != _client_ip(request):
            raise HTTPException(status_code=401, detail="unauthorized")

        # The sign key the challenge is checked against: the stored pinned key if
        # the identity exists, else the key presented now (first-use pin).
        stored = db.get_identity(sess.user_id)
        if stored is not None:
            sign_pub = stored["ed25519_pub"]
            if body.signPub != sign_pub:
                # A different sign key than the pinned one — refuse (no swap).
                raise HTTPException(status_code=403, detail="forbidden")
        else:
            sign_pub = body.signPub

        try:
            ok = challenge_store.verify(
                x_session,
                body.signature,
                sign_pub,
                user_id=sess.user_id,
                login=sess.login,
                src_ip=_client_ip(request),
                origin=expected_origin,
            )
        except ChallengeError:
            raise HTTPException(status_code=401, detail="unauthorized") from None
        if not ok:
            raise HTTPException(status_code=401, detail="unauthorized")

        sess.verified = True
        sess.sign_pub = sign_pub
        sess.last_seen = now  # start the idle timer from verification
        return {"ok": True}

    # ----- GET /identity/bootstrap (PRE-AUTH wrapped-blob bootstrap) ----------
    @router.get("/identity/bootstrap")
    def identity_bootstrap(request: Request):
        """Serve the connecting user THEIR OWN passphrase-wrapped private-keys blob,
        WITHOUT a verified Ed25519 challenge session.

        Why this route exists (the returning/roaming-login chicken-and-egg): a
        browser reloading or logging in on a 2nd device needs the wrapped blob to
        unwrap its signing key, but `GET /identity/me/wrapped` is auth-gated and
        authenticating requires signing the challenge WITH that very key. This route
        breaks the cycle: it returns the blob first, so the client can unwrap, then
        run the full challenge handshake. `GET /identity/me/wrapped` (the authed one)
        is kept as-is for any post-auth re-read.

        Why it is SAFE to serve pre-auth (document for the security reviewer):
          * The wrapped blob is encrypted with the user's high-entropy diceware
            passphrase (Argon2id) and is ALREADY server-stored; spec §5.2 already
            treats it as only offline-crackable WITHOUT the passphrase. Serving it
            adds no new exposure — it is useless without the passphrase.
          * The user is derived STRICTLY from the source IP via the SAME
            `resolve_account` whois path the auth gate uses, which REJECTS
            loopback / LAN / link-local / self / non-CGNAT origins (spec C2). A
            local/LAN process is refused; a contractor only ever resolves to itself.
          * We return ONLY the resolved user's OWN blob — never another user's — and
            NEVER accept a userId from the request/query/body (it is whois-derived).
          * The ONLY thing returned is the (passphrase-encrypted) wrapped blob plus
            its NON-SECRET public KDF params + secretbox nonce. No private key, no
            plaintext, nothing usable without the passphrase ever leaves.

        It applies a STRENGTHENED same-origin gate for a pre-auth read and is
        per-IP rate-limited (pre-auth surface). Logging hygiene: nothing identity-
        bearing or blob-byte-bearing is ever logged here (no log calls).

        Origin gate for this READ (why it differs from the POST routes): the shared
        guard treats safe reads as unguarded, which is too loose for a pre-auth blob
        read. But we ALSO cannot force the POST path verbatim: a browser does NOT
        send an `Origin` header on a SAME-ORIGIN GET, and the POST path REQUIRES
        Origin present — so it would wrongly 403 the legitimate first-party reload.
        Instead we require the two signals a cross-site caller cannot forge on a
        simple request:
          * the X-SecureChat custom header == "1" — a cross-origin `fetch` adding it
            triggers a CORS preflight we never approve, and a simple cross-site
            form/img/script cannot set it AND cannot read a JSON response anyway, and
          * Sec-Fetch-Site is browser-set (a page cannot override it): when present it
            MUST be same-origin/none; we tolerate it ABSENT (older browsers) because
            the custom header already blocks the cross-site case.
        When the browser DOES send Origin (e.g. some configurations), it must match
        exactly (defense in depth). This is strictly tighter than the bare-GET guard
        and closes the cross-site-read vector without breaking same-origin reloads."""
        x_securechat = request.headers.get("x-securechat")
        sec_fetch_site = request.headers.get("sec-fetch-site")
        origin = request.headers.get("origin")
        # 1. Un-forgeable-cross-site custom header (the load-bearing CSRF/read gate).
        if x_securechat != "1":
            raise HTTPException(status_code=403, detail="forbidden")
        # 2. Fetch-Metadata: a PRESENT value must be first-party; absent is tolerated
        #    (the custom header already blocks the cross-site case).
        if sec_fetch_site is not None and sec_fetch_site not in ("same-origin", "none"):
            raise HTTPException(status_code=403, detail="forbidden")
        # 3. Origin, when present, must match exactly (browsers omit it on same-origin
        #    GETs, so we cannot REQUIRE it without breaking the legitimate reload).
        if origin is not None and origin != expected_origin:
            raise HTTPException(status_code=403, detail="forbidden")
        # Rate-limit BEFORE the (potentially subprocess-spawning) whois resolve
        # (Codex finding): `_resolve` -> `resolve_account` runs `tailscale whois` for
        # any well-formed tailnet (CGNAT) source IP, even an UNKNOWN one. Capping
        # only AFTER resolve would let an over-limit (or unknown-but-tailnet) IP force
        # a whois subprocess on every request — a DoS amplifier. So gate on the cheap
        # transport source IP FIRST: it is read straight off the socket (no whois, no
        # body), so the cap bounds the whois calls per source IP. Keyed by src_ip, so
        # one IP cannot inflate another's count (and a local/LAN/self IP is rejected
        # by the resolve below regardless). Over the cap -> 429.
        src_ip = _client_ip(request)
        if not _bootstrap_rate_ok(src_ip, time_fn()):
            raise HTTPException(status_code=429, detail="too many requests")
        # Resolve the user STRICTLY from the source IP (rejects loopback/LAN/self/
        # non-tailnet). NEVER read a userId from the request — only whois decides.
        account = _resolve(request)
        user_id = account["userId"]
        ident = db.get_identity(user_id)
        if ident is None:
            # No identity yet -> the client shows the first-login (generate
            # passphrase) flow. Never invent a blob; never 404 (that is a normal
            # first-login state, not an error).
            return {"userId": user_id, "initialized": False}
        return {
            "userId": user_id,
            "kdfSalt": ident["kdf_salt"],
            "kdfOps": ident["kdf_ops"],
            "kdfMem": ident["kdf_mem"],
            "kdfAlg": ident["kdf_alg"],
            # Opaque secretbox nonce, returned VERBATIM (base64url, never decoded) —
            # identical contract to GET /identity/me/wrapped. Not secret.
            "nonce": ident["kdf_nonce"],
            # The wrapped ciphertext, encoded with the wire helper (base64url) so the
            # browser decodes it the same way it does for the authed wrapped route.
            "ciphertext": encode_wire(ident["wrapped_privkeys"]),
            "initialized": True,
        }

    # ----- GET /me -----------------------------------------------------------
    @router.get("/me")
    def me(request: Request):
        sess = _require_session(request)
        return {
            "userId": sess.user_id,
            "role": sess.role,
            "initialized": db.identity_exists(sess.user_id),
            "keyChangePending": db.is_send_blocked(sess.user_id),
        }

    # ----- POST /ws/ticket (mint a one-use WebSocket ticket — Finding F5) -----
    @router.post("/ws/ticket")
    def ws_ticket(request: Request):
        """Mint a short-lived, SINGLE-USE WebSocket auth ticket (Finding F5).

        Fully B4-gated: it runs the SAME `_require_session` gate (origin + custom
        header + verified session) as every other state-changing REST route, so
        only an already-authenticated browser can mint a ticket. The ticket is a
        fresh random token bound to {session_id, user_id, src_ip, origin}; the WS
        handshake consumes it (delete-on-use) and re-checks the binding. The token
        is NOT the session token, so it can leak into an access log without exposing
        the session (it is single-use and 30s-lived). Pruned on each mint."""
        sess = _require_session(request)
        src_ip = _client_ip(request)
        now = time_fn()
        _prune_ws_tickets(now)  # keep the store bounded (no background sweeper)
        token = secrets.token_urlsafe(32)
        with _tables_lock:
            ws_tickets[token] = _WsTicket(
                token=token,
                session_id=sess.session_id,
                user_id=sess.user_id,
                src_ip=src_ip,
                origin=expected_origin,
                expiry=now + ws_ticket_ttl_s,
            )
        return {"ticket": token, "expiresInSeconds": ws_ticket_ttl_s}

    # ----- POST /identity/init (once, then locked — H4) ----------------------
    @router.post("/identity/init")
    def identity_init(request: Request, body: IdentityInitIn):
        sess = _require_session(request)
        # B8: the uploaded bundle/wrapped MUST be for the authenticated account.
        if body.bundle.userId != sess.user_id or body.wrapped.userId != sess.user_id:
            raise HTTPException(status_code=403, detail="forbidden")
        # Finding 3 (C2/B4): the bundle we PIN must be the SAME Ed25519 key whose
        # possession the challenge just proved (`sess.sign_pub`, set on verify).
        # init-once is irreversible, so pinning a different key here would lock the
        # account to a key whose possession was never proven. Refuse the mismatch.
        if sess.sign_pub is None or body.bundle.signPub != sess.sign_pub:
            raise HTTPException(status_code=403, detail="forbidden")
        # Finding 3 (spec H2): the keyId we PIN must actually be the hash of the
        # submitted keys. The old-key rotation signature (and any peer's pin) is
        # over the keyId, so a keyId not bound to its keys would let a tampered
        # bundle keep a valid signature while swapping the real signPub/boxPub.
        # Re-derive it and refuse a mismatch (403); a malformed key -> 400.
        try:
            expected_key_id = _compute_key_id(body.bundle.signPub, body.bundle.boxPub)
        except _KeyIdError:
            raise HTTPException(status_code=400, detail="bad request") from None
        if body.bundle.keyId != expected_key_id:
            raise HTTPException(status_code=403, detail="forbidden")
        if db.identity_exists(sess.user_id):
            # Init-once: a profile is accepted ONCE then locked (spec H4).
            raise HTTPException(status_code=409, detail="already initialized")
        # Codex hygiene: the opaque pass-throughs `kdfSalt` and the secretbox `nonce`
        # are stored VERBATIM (never decoded), but the wire contract is libsodium
        # URLSAFE_NO_PADDING — the browser only ever emits canonical base64url-no-pad.
        # VALIDATE (do not transform) them with the SAME rule the wire decoder uses, so
        # a malformed value is a clean 400 instead of silently persisting a value that
        # violates the no-padding contract. Storage/return stays verbatim (we check,
        # never re-encode). Check BEFORE any DB write so the fail is clean.
        if not is_wire_b64(body.wrapped.kdfSalt) or not is_wire_b64(body.wrapped.nonce):
            raise HTTPException(status_code=400, detail="bad request")
        # The wrapped private-keys blob is uploaded by the browser as base64url
        # (libsodium URLSAFE_NO_PADDING). Decode with the wire helper, failing
        # closed: a malformed value is a clean 400 (generic — no detail leak) and
        # nothing is written. Decode BEFORE any DB write so the fail is clean.
        try:
            wrapped_ciphertext = decode_wire(body.wrapped.ciphertext)
        except ValueError:
            raise HTTPException(status_code=400, detail="bad request") from None
        # Finding F2: write-once at the DB layer. `insert_identity_once` is a plain
        # INSERT, so a race / second init can never overwrite the irreversible first
        # pin — sqlite raises IntegrityError, which we map to the same 409 the
        # pre-check returns. (The pre-check above stays as defense in depth.)
        try:
            db.init_identity_atomic(
                sess.user_id,
                body.bundle.boxPub,
                body.bundle.signPub,
                body.bundle.keyId,
                wrapped_ciphertext,
                body.wrapped.kdfSalt,
                body.wrapped.kdfOps,
                body.wrapped.kdfMem,
                body.wrapped.kdfAlg,
                body.wrapped.nonce,
            )
        except sqlite3.IntegrityError:
            raise HTTPException(status_code=409, detail="already initialized") from None
        # The verified session is now bound to this pinned sign key.
        sess.sign_pub = body.bundle.signPub
        return {"ok": True}

    # ----- POST /identity/rotate (old-key-signed; pending re-verify) ---------
    @router.post("/identity/rotate")
    def identity_rotate(request: Request, body: IdentityRotateIn):
        sess = _require_session(request)
        if body.bundle.userId != sess.user_id or body.wrapped.userId != sess.user_id:
            raise HTTPException(status_code=403, detail="forbidden")
        stored = db.get_identity(sess.user_id)
        if stored is None:
            # You cannot rotate before you have pinned an initial key.
            raise HTTPException(status_code=409, detail="not initialized")

        # Refuse a second rotation while one is already pending (Finding 2). Two
        # simultaneous pending rows could permanently send-block the account, and
        # there is no API path to clear the extra one. The existing pending
        # rotation must be confirmed (or future-cancelled) out of band first.
        if db.has_pending_rotation(sess.user_id):
            raise HTTPException(status_code=409, detail="key change already pending")

        # Finding 3 (spec H2): the NEW keyId must be the hash of the NEW keys before
        # we trust it. The old-key signature below is over `body.bundle.keyId`, so a
        # keyId NOT bound to the submitted signPub/boxPub would let a tampered bundle
        # carry a valid signature over a keyId while swapping the real keys. Re-derive
        # and refuse a mismatch (403); a malformed key -> 400.
        try:
            expected_key_id = _compute_key_id(body.bundle.signPub, body.bundle.boxPub)
        except _KeyIdError:
            raise HTTPException(status_code=400, detail="bad request") from None
        if body.bundle.keyId != expected_key_id:
            raise HTTPException(status_code=403, detail="forbidden")

        # The rotation MUST be signed by the OLD (currently-pinned) Ed25519 key
        # over the NEW keyId bytes (spec C3/H4). Verify against the stored pub.
        if not _verify_old_key_signature(
            old_sign_pub_b64=stored["ed25519_pub"],
            new_key_id=body.bundle.keyId,
            signature_b64=body.oldKeySignature,
        ):
            raise HTTPException(status_code=403, detail="forbidden")

        # Codex hygiene (mirrors identity_init): VALIDATE — never transform — the
        # opaque `kdfSalt` + secretbox `nonce` against the SAME wire rule the decoder
        # uses, so a value violating the no-padding contract is a clean 400 rather than
        # silently persisted. Storage/return stays verbatim. Check BEFORE the DB write.
        if not is_wire_b64(body.wrapped.kdfSalt) or not is_wire_b64(body.wrapped.nonce):
            raise HTTPException(status_code=400, detail="bad request")
        # The wrapped private-keys blob is uploaded by the browser as base64url
        # (libsodium URLSAFE_NO_PADDING). Decode with the wire helper, failing
        # closed: a malformed value is a clean 400 (generic — no detail leak) and
        # nothing is written. Decode BEFORE the DB write so the fail is clean.
        try:
            wrapped_ciphertext = decode_wire(body.wrapped.ciphertext)
        except ValueError:
            raise HTTPException(status_code=400, detail="bad request") from None
        # Accept the rotation as PENDING-REVERIFY: append (does NOT repoint the
        # pinned identity yet) so sends are blocked until confirmed out of band.
        # Carry the FULL new bundle (new box key + opaque wrapped private blob +
        # KDF params) so confirm can promote the WHOLE identity, not just the sign
        # key (Finding 1). The wrapped blob stays opaque (blind relay).
        #
        # Finding F4: the partial unique index (one 'pending' row per user) makes the
        # insert ITSELF atomic against a racing second rotation — if two requests both
        # pass the `has_pending_rotation` pre-check above, exactly one INSERT wins and
        # the loser raises IntegrityError, which we map to the same 409 the pre-check
        # returns. (The pre-check stays as the fast, friendly path.)
        try:
            db.append_key_history(
                sess.user_id,
                body.bundle.keyId,
                body.bundle.signPub,
                status="pending",
                x25519_pub=body.bundle.boxPub,
                wrapped_privkeys=wrapped_ciphertext,
                kdf_salt=body.wrapped.kdfSalt,
                kdf_ops=body.wrapped.kdfOps,
                kdf_mem=body.wrapped.kdfMem,
                kdf_alg=body.wrapped.kdfAlg,
                # Carry the new secretbox nonce too (opaque base64url, never decoded)
                # so confirm can promote it into `identity` — without it post-rotation
                # roaming login pulls a nonce that no longer matches the wrapped blob.
                kdf_nonce=body.wrapped.nonce,
            )
        except sqlite3.IntegrityError:
            raise HTTPException(status_code=409, detail="key change already pending") from None
        return {"ok": True, "status": "pending"}

    # ----- GET /identity/me/wrapped -----------------------------------------
    @router.get("/identity/me/wrapped")
    def identity_wrapped(request: Request):
        sess = _require_session(request)
        ident = db.get_identity(sess.user_id)
        if ident is None:
            raise HTTPException(status_code=404, detail="not found")
        return {
            "userId": sess.user_id,
            "kdfSalt": ident["kdf_salt"],
            "kdfOps": ident["kdf_ops"],
            "kdfMem": ident["kdf_mem"],
            "kdfAlg": ident["kdf_alg"],
            # The wrapped-secretbox nonce, returned VERBATIM as the opaque base64url
            # string the client uploaded (never decoded; not via wire_b64). The
            # browser needs it to call crypto_secretbox_open_easy and unwrap on a
            # 2nd device (roaming login). Field name `nonce` matches WrappedKeys in
            # client/src/crypto/types.ts. The nonce is NOT secret.
            "nonce": ident["kdf_nonce"],
            # The client decodes this with base64url-no-padding; encode with the
            # wire helper so the ciphertext is decodable by the browser.
            "ciphertext": encode_wire(ident["wrapped_privkeys"]),
        }

    # ----- GET /contacts -----------------------------------------------------
    @router.get("/contacts")
    def contacts(request: Request):
        sess = _require_session(request)
        # Hub-and-spoke peers derived dynamically from allowed_convs.
        contact_ids = sorted(
            {
                member
                for pair in allowed_convs.values()
                if sess.user_id in pair
                for member in pair
                if member != sess.user_id
            }
        )
        out = []
        for cid in contact_ids:
            ident = db.get_identity(cid)
            if ident is None:
                # Not yet provisioned — skip; never invent a bundle.
                continue
            out.append(
                {
                    "userId": cid,
                    "boxPub": ident["x25519_pub"],
                    "signPub": ident["ed25519_pub"],
                    "keyId": ident["key_id"],
                }
            )
        return {"contacts": out}

    # ----- GET /conversations/{conv_id}/messages ----------------------------
    @router.get("/conversations/{conv_id}/messages")
    def get_messages(request: Request, conv_id: str, since: int = 0):
        sess = _require_session(request)
        members = _allowed_members_or_404(conv_id)
        if sess.user_id not in members:
            # Not a member — 403, never leak any rows.
            raise HTTPException(status_code=403, detail="forbidden")
        try:
            rows = db.messages_for(conv_id, sess.user_id, since_seq=since)
        except NotAMember:
            # Membership was ALREADY proven above against the fixed 2-DM allowlist, so a
            # NotAMember here means only that the conversation ROW does not exist yet —
            # i.e. an allowlisted member is opening a DM that has no messages so far.
            # The correct answer is an EMPTY list, not 403: a brand-new conversation
            # must be openable (the client syncs on open BEFORE the first send, and a
            # spurious 403 there corrupts its message-chain state). No rows exist, so
            # nothing can leak. (A genuine non-member was already rejected above.)
            return {"messages": []}
        return {"messages": [_msg_out(r) for r in rows]}

    # ----- POST /conversations/{conv_id}/messages ---------------------------
    @router.post("/conversations/{conv_id}/messages")
    def post_message(request: Request, conv_id: str, body: PostMessageIn):
        sess = _require_session(request)
        members = _allowed_members_or_404(conv_id)
        # B8: sender from the SESSION, never the body — and must be a member.
        if sess.user_id not in members:
            raise HTTPException(status_code=403, detail="forbidden")
        # Block sends while this account has a pending (unconfirmed) key rotation.
        if db.is_send_blocked(sess.user_id):
            raise HTTPException(status_code=409, detail="key change pending re-verify")

        env = body.envelope
        # F6: the envelope's top-level senderId must equal the session-derived
        # sender. The server STILL stores `sess.user_id` (never the body — B8); this
        # just fails a confused/malicious client fast so the stored senderId can
        # never disagree with the signed payload's senderId.
        if env.senderId != sess.user_id:
            raise HTTPException(status_code=400, detail="bad request")
        # The envelope's convId must match the path (no cross-conversation reuse).
        if env.convId != conv_id:
            raise HTTPException(status_code=400, detail="bad request")
        # The sealed recipient set must EXACTLY equal the two members (B8).
        if set(env.sealed.keys()) != set(members):
            raise HTTPException(status_code=400, detail="bad request")

        created_at = int(time_fn())  # the injected clock (single source of time)
        # Finding F4: insert ATOMICALLY with a re-check that the sender has no pending
        # rotation, so a send can never slip past a rotation that lands between the
        # fast pre-check above and the insert (the pre-check stays for the friendly
        # path). The atomic method also ensures the conversation row. A pending
        # rotation at insert time -> SendBlocked -> the same 409 the pre-check gives;
        # a duplicate msg_id/seq -> generic 409 conflict.
        try:
            db.insert_message_unless_send_blocked(
                conv_id=conv_id,
                msg_id=env.msgId,
                sender_id=sess.user_id,  # derived from the session (B8)
                sender_key_id=env.senderKeyId,  # round-trip so recipients can verify
                seq=env.seq,
                created_at=created_at,
                sealed=env.sealed,
                signature=env.signature,
                has_attachment=False,
                member_a=members[0],
                member_b=members[1],
            )
        except SendBlocked:
            raise HTTPException(status_code=409, detail="key change pending re-verify") from None
        except Exception:
            # INTENTIONAL broad catch (M7 uniform-error posture, asserted by
            # test_insert_failure_is_generic_409_no_secret_detail): every insert
            # failure — a duplicate msg_id/seq collision OR any other DB error — is
            # mapped to ONE generic 409 with no detail, so the client can never
            # distinguish (or learn anything from) the failure mode. Do NOT narrow
            # this to sqlite3.IntegrityError: that would leak the failure class via a
            # 409-vs-500 status split.
            raise HTTPException(status_code=409, detail="conflict") from None

        # Live-push (Task 2.8): after the message is durably stored, fan it out to
        # connected WS members as the SAME opaque envelope (blind relay — no
        # plaintext/keys exist to leak). Done AFTER the commit so persistence never
        # depends on a live socket, and best-effort so a push failure can never fail
        # an already-stored message (the recipient still pulls it via GET). The
        # pushed shape is IDENTICAL to what GET returns (`_msg_out`) — camelCase,
        # ciphertext only, incl. the server-derived senderId + createdAt — so a live
        # recipient sees exactly what a subsequent GET would.
        if on_message is not None:
            envelope = {
                "msgId": env.msgId,
                "convId": conv_id,
                "senderId": sess.user_id,  # server-derived (B8), not the body
                "senderKeyId": env.senderKeyId,
                "seq": env.seq,
                "createdAt": created_at,
                "sealed": env.sealed,
                "signature": env.signature,
                "hasAttachment": False,
            }
            try:
                on_message(conv_id, envelope)
            except Exception:
                # A broken live-push must NEVER surface as a failed send — the
                # message is already committed and fetchable. Swallow (no detail).
                pass
        return {"ok": True}

    # ----- local helpers bound to this router's collaborators ---------------
    def _allowed_members_or_404(conv_id: str) -> tuple[str, str]:
        members = allowed_convs.get(conv_id)
        if members is None:
            # Not in the hub-and-spoke DM allowlist (B8) — reject as a bad request.
            raise HTTPException(status_code=400, detail="bad request")
        return members

    # Expose the B4 session gate so a SIBLING router (the blob store, Task 2.6)
    # can reuse the EXACT same authenticated-session check + session table rather
    # than duplicating (and risking divergence of) the auth logic. It returns the
    # resolved `_Session`; callers read `sess.user_id`/`sess.role`. This is the
    # single integration seam Task 2.6 needs — the gate stays defined here.
    router.require_session = _require_session  # type: ignore[attr-defined]

    # Expose the framework-agnostic B4 gate so a non-`Request` caller can
    # authenticate using the SAME session table + auth logic, raising
    # `HandshakeError` on rejection. Single-sourced (see `_authenticate_handshake`).
    router.authenticate_handshake = _authenticate_handshake  # type: ignore[attr-defined]

    # Expose the one-use WS-ticket authenticator (Finding F5) so the WS handshake —
    # which has no `Request` and cannot send the X-SecureChat custom header from a
    # native browser WebSocket — can authenticate BEFORE accept with a `?ticket=`
    # token. It funnels into the SAME `_validate_session` gate, so the session/
    # identity checks never diverge from the REST path.
    router.authenticate_ws_ticket = authenticate_ws_ticket  # type: ignore[attr-defined]

    return router


# --------------------------------------------------------------------------- #
# pure helpers (no router state)                                               #
# --------------------------------------------------------------------------- #
class _KeyIdError(ValueError):
    """Raised when a bundle's signPub/boxPub cannot be decoded to compute the keyId.
    Distinguishes a MALFORMED bundle (-> HTTP 400) from a well-formed bundle whose
    keyId simply does not match its keys (-> HTTP 403)."""


def _compute_key_id(sign_pub_b64: str, box_pub_b64: str) -> str:
    """Re-derive the bundle's keyId from its keys, EXACTLY as the browser client
    does (Finding 3 / spec H2 / `client/src/crypto/identity.ts::computeKeyId`):

        keyId = b64url( BLAKE2b-8( signPub_bytes || boxPub_bytes ) )

    The signPub (Ed25519, 32B) is concatenated BEFORE the boxPub (X25519, 32B);
    libsodium's `crypto_generichash` is BLAKE2b, so an 8-byte-digest blake2b over
    the concatenation matches the client byte-for-byte, and the digest is encoded
    base64url-no-padding (the wire dialect). Binding the pinned/rotated keyId to
    the actual keys stops a tampered bundle from keeping a valid signature over a
    keyId while swapping the real keys underneath it.

    signPub/boxPub are the bundle's base64url public keys; they are decoded with
    `decode_wire` (the strict wire dialect). A malformed value — bad base64url OR
    the wrong key length — raises `_KeyIdError` so the route can answer 400 (bad
    request) rather than 403 (mismatch). The length check (both keys are exactly 32
    bytes: Ed25519 + X25519) refuses pinning structurally-invalid key material; it
    can never reject a real client bundle (the client always sends 32-byte keys —
    `client/src/crypto/identity.ts`)."""
    try:
        sign_pub = decode_wire(sign_pub_b64)
        box_pub = decode_wire(box_pub_b64)
    except ValueError as exc:  # WireB64Error subclasses ValueError
        raise _KeyIdError("malformed bundle public key") from exc
    # Ed25519 and X25519 public keys are both 32 bytes. Refuse anything else so a
    # bundle can never pin a keyId computed over structurally-invalid key bytes.
    if len(sign_pub) != 32 or len(box_pub) != 32:
        raise _KeyIdError("bundle public key has the wrong length")
    digest = nacl.hash.blake2b(
        sign_pub + box_pub, digest_size=8, encoder=nacl.encoding.RawEncoder
    )
    return encode_wire(digest)


def _verify_old_key_signature(
    *, old_sign_pub_b64: str, new_key_id: str, signature_b64: str
) -> bool:
    """True iff `signature_b64` is a valid Ed25519 signature over the new keyId
    bytes by the OLD pinned public key. Fail closed (False) on any bad/malformed
    material — never raise (attacker-controlled input). The old pubkey (a stored
    client bundle) and the rotation signature (from the browser) are base64url-
    no-padding (libsodium URLSAFE_NO_PADDING), so decode with the wire helper;
    `WireB64Error` subclasses `ValueError`, so the fail-closed except catches it."""
    try:
        pub = decode_wire(old_sign_pub_b64)
        sig = decode_wire(signature_b64)
    except (ValueError, base64.binascii.Error):
        return False
    try:
        vk = VerifyKey(pub)
    except Exception:
        return False
    try:
        vk.verify(new_key_id.encode("utf-8"), sig)
    except (BadSignatureError, ValueError):
        return False
    return True


def _msg_out(row: dict) -> dict:
    """Project a stored ciphertext row to the wire shape. Ciphertext only — no
    plaintext exists. Field names mirror the Envelope contract (camelCase)."""
    return {
        "msgId": row["msg_id"],
        "convId": row["conv_id"],
        "senderId": row["sender_id"],
        "senderKeyId": row["sender_key_id"],
        "seq": row["seq"],
        "createdAt": row["created_at"],
        "sealed": row["sealed"],
        "signature": row["signature"],
        "hasAttachment": row["has_attachment"],
    }
