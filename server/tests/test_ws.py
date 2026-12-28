# server/tests/test_ws.py
"""Tests for the authenticated WebSocket push + presence layer (Task 2.7, spec M2 /
amendment B4).

The WS layer pushes new ciphertext envelopes to the connected members of a
conversation in real time. It is held to the SAME blind-relay + auth invariants as
every REST route:

  * AUTHENTICATE BEFORE ACCEPT (B4): a handshake without a resolved Tailscale
    identity (Task 2.2) + a verified Ed25519 challenge (Task 2.3) + the origin
    guard (Task 2.4) is CLOSED before `accept()`. An unauthenticated peer never
    gets an open socket and never receives a single byte.
  * MEMBERSHIP AUTHZ (B8): every pushed conversation is authorized against
    membership. An authed member receives new-envelope events for THEIR
    conversations only; a non-member never receives them — even if the server
    broadcasts to the conversation, the non-member's socket is not on the fan-out
    list for a conversation it does not belong to.
  * BLIND RELAY: the only thing pushed is the OPAQUE envelope (ciphertext +
    signature) the server already stores; no plaintext/keys exist to leak.
  * RATE LIMIT: a single source IP cannot open more than the configured number of
    concurrent connections — the (N+1)th handshake is refused.

The wired app (membership API router for auth + the WS route sharing the same
session table + DB) and the WS-aware harness live in `_securechat_testkit.py`.
"""

from __future__ import annotations

import os

import pytest
from _securechat_testkit import (  # type: ignore[import-not-found]
    ACCOUNT_IP,
    WRITE_HEADERS,
    FakeClock,
    Harness,
    b64,
    build_ws_app,
    compute_key_id,
    db_from_app,
    make_box_pub,
    make_ws_harness,
)
from fastapi.testclient import TestClient
from nacl.signing import SigningKey
from starlette.websockets import WebSocketDisconnect


def _envelope(conv_id: str, sender: str, recipients: list[str], seq: int = 1) -> dict:
    """A minimal OPAQUE envelope (ciphertext + signature) — what the relay pushes."""
    return {
        "v": 1,
        "convId": conv_id,
        "msgId": f"m-{conv_id}-{seq}",
        "senderId": sender,
        "senderKeyId": "keyid-b64",
        "seq": seq,
        "sealed": {r: f"ct_for_{r}" for r in recipients},
        "signature": "sig-b64",
    }


# --------------------------------------------------------------------------- #
# B4 / F5: authenticate BEFORE accept (one-use ticket)                        #
# --------------------------------------------------------------------------- #
def test_unauthenticated_handshake_is_closed_before_accept(ws_ctx):
    app, store, hub = ws_ctx
    # A WS connect with NO ticket (and no session) must be rejected before the
    # socket is ever accepted: the context-manager open should raise.
    h = Harness(app, store, "alice")  # NO challenge handshake -> no session/ticket
    with pytest.raises(WebSocketDisconnect):
        with h.client.websocket_connect(
            "/ws",
            headers={"Origin": "https://securechat.tailnet.ts.net", "Sec-Fetch-Site": "same-origin"},
        ) as ws:
            ws.receive_json()


def test_handshake_with_unknown_ticket_is_closed_before_accept(ws_ctx):
    app, store, hub = ws_ctx
    h = make_ws_harness(ws_ctx, "alice")
    with pytest.raises(WebSocketDisconnect):
        with h.client.websocket_connect(
            "/ws?ticket=not-a-real-ticket",
            headers={"Origin": "https://securechat.tailnet.ts.net", "Sec-Fetch-Site": "same-origin"},
        ) as ws:
            ws.receive_json()


def test_handshake_with_foreign_origin_is_closed_before_accept(ws_ctx):
    app, store, hub = ws_ctx
    h = make_ws_harness(ws_ctx, "alice")
    ticket = h.mint_ws_ticket()  # a VALID ticket...
    with pytest.raises(WebSocketDisconnect):
        # ...but a foreign Origin on the upgrade must still be refused before accept.
        with h.client.websocket_connect(
            f"/ws?ticket={ticket}",
            headers={"Origin": "https://evil.example.com", "Sec-Fetch-Site": "cross-site"},
        ) as ws:
            ws.receive_json()


# --------------------------------------------------------------------------- #
# Push + membership authz (B8)                                                #
# --------------------------------------------------------------------------- #
def test_authed_member_receives_pushed_envelope_for_their_conv(ws_ctx):
    app, store, hub = ws_ctx
    z = make_ws_harness(ws_ctx, "alice")
    with z.ws_connect() as ws:
        # First frame after accept is a presence/hello frame (online dot).
        hello = ws.receive_json()
        assert hello["type"] == "presence"
        # Broadcast a new envelope to alice|bob (alice is a member).
        env = _envelope("alice|bob", "bob", ["alice", "bob"])
        hub.broadcast_envelope("alice|bob", env)
        msg = ws.receive_json()
        assert msg["type"] == "message"
        assert msg["convId"] == "alice|bob"
        assert msg["envelope"]["msgId"] == env["msgId"]
        # Only the opaque envelope travels — ciphertext + signature, no plaintext.
        assert msg["envelope"]["sealed"] == env["sealed"]


def test_non_member_never_receives_an_envelope_for_a_foreign_conv(ws_ctx):
    app, store, hub = ws_ctx
    # carol connects; a alice|bob message is broadcast. carol is NOT a member of
    # alice|bob and must never receive it.
    a = make_ws_harness(ws_ctx, "carol")
    with a.ws_connect() as ws:
        hello = ws.receive_json()
        assert hello["type"] == "presence"
        env = _envelope("alice|bob", "bob", ["alice", "bob"])
        hub.broadcast_envelope("alice|bob", env)
        # carol should receive NOTHING for alice|bob. Prove it by broadcasting a
        # message carol IS entitled to (alice|carol) and asserting THAT is the very
        # next frame — the foreign one was never queued for carol.
        own = _envelope("alice|carol", "alice", ["alice", "carol"], seq=2)
        hub.broadcast_envelope("alice|carol", own)
        nxt = ws.receive_json()
        assert nxt["type"] == "message"
        assert nxt["convId"] == "alice|carol"
        assert nxt["envelope"]["msgId"] == own["msgId"]


def test_contractor_only_pushed_their_own_dm(ws_ctx):
    app, store, hub = ws_ctx
    # bob connects; broadcasting to alice|carol must not reach bob, broadcasting
    # to alice|bob must.
    s = make_ws_harness(ws_ctx, "bob")
    with s.ws_connect() as ws:
        assert ws.receive_json()["type"] == "presence"
        hub.broadcast_envelope("alice|carol", _envelope("alice|carol", "alice", ["alice", "carol"]))
        own = _envelope("alice|bob", "alice", ["alice", "bob"], seq=2)
        hub.broadcast_envelope("alice|bob", own)
        nxt = ws.receive_json()
        assert nxt["convId"] == "alice|bob"
        assert nxt["envelope"]["msgId"] == own["msgId"]


# --------------------------------------------------------------------------- #
# Push-only relay: client frames are IGNORED, not fatal                       #
# --------------------------------------------------------------------------- #
def test_client_binary_frame_is_ignored_socket_stays_open(ws_ctx):
    """A client BINARY frame must NOT tear down the member's live push socket.

    The relay is push-only: the docstring promises client frames are ignored.
    A binary frame yields a starlette message with only a 'bytes' key, so the
    old reader's `receive_text()` (`message['text']`) raised KeyError and
    silently dropped the socket. After the fix, sending a binary frame is a
    no-op and a subsequently broadcast envelope is still delivered.
    """
    app, store, hub = ws_ctx
    z = make_ws_harness(ws_ctx, "alice")
    with z.ws_connect() as ws:
        assert ws.receive_json()["type"] == "presence"
        # Client sends a stray BINARY frame — must be ignored, socket stays open.
        ws.send_bytes(b"\x00\x01\x02 not a command")
        # The socket is still live: a pushed envelope is delivered as normal.
        env = _envelope("alice|bob", "bob", ["alice", "bob"])
        hub.broadcast_envelope("alice|bob", env)
        msg = ws.receive_json()
        assert msg["type"] == "message"
        assert msg["convId"] == "alice|bob"
        assert msg["envelope"]["msgId"] == env["msgId"]


def test_client_text_frame_is_ignored_socket_stays_open(ws_ctx):
    """A client TEXT frame is likewise ignored (push-only); socket stays open."""
    app, store, hub = ws_ctx
    z = make_ws_harness(ws_ctx, "alice")
    with z.ws_connect() as ws:
        assert ws.receive_json()["type"] == "presence"
        ws.send_text("hello-server")  # ignored, not parsed as an action
        env = _envelope("alice|bob", "bob", ["alice", "bob"], seq=3)
        hub.broadcast_envelope("alice|bob", env)
        msg = ws.receive_json()
        assert msg["type"] == "message"
        assert msg["envelope"]["msgId"] == env["msgId"]


# --------------------------------------------------------------------------- #
# Typing indicator (ephemeral client->server->other-member relay)             #
#                                                                             #
# A CLIENT->server frame {"type":"typing","convId":"<id>"} is relayed by the  #
# hub as an ephemeral {"type":"typing","convId","userId":<sender>} to ONLY    #
# the OTHER member's connections. It is NEVER stored, NEVER carries message    #
# text, and a non-member / garbage frame must be a forward-compatible no-op    #
# that never tears down the socket.                                            #
# --------------------------------------------------------------------------- #
def test_typing_frame_relays_only_to_the_other_member(ws_ctx):
    """alice sends a typing frame for alice|bob; bob receives an ephemeral typing
    frame naming alice — and NOTHING else (no message text, no storage)."""
    app, store, hub = ws_ctx
    z = make_ws_harness(ws_ctx, "alice")
    s = make_ws_harness(ws_ctx, "bob")
    with z.ws_connect() as zws, s.ws_connect() as sws:
        assert zws.receive_json()["type"] == "presence"
        assert sws.receive_json()["type"] == "presence"
        # alice (a member of alice|bob) signals typing.
        zws.send_json({"type": "typing", "convId": "alice|bob"})
        # bob (the OTHER member) receives the ephemeral typing relay.
        frame = sws.receive_json()
        assert frame == {"type": "typing", "convId": "alice|bob", "userId": "alice"}
        # The relay carries ONLY userId + convId — no message body / ciphertext keys.
        assert set(frame.keys()) == {"type", "convId", "userId"}


def test_typing_frame_is_not_echoed_back_to_the_sender(ws_ctx):
    """The sender's own connection must NOT receive its own typing relay (it is for
    the OTHER member only)."""
    app, store, hub = ws_ctx
    z = make_ws_harness(ws_ctx, "alice")
    s = make_ws_harness(ws_ctx, "bob")
    with z.ws_connect() as zws, s.ws_connect() as sws:
        assert zws.receive_json()["type"] == "presence"
        assert sws.receive_json()["type"] == "presence"
        zws.send_json({"type": "typing", "convId": "alice|bob"})
        # bob gets the relay (proves it was processed)...
        assert sws.receive_json() == {"type": "typing", "convId": "alice|bob", "userId": "alice"}
        # ...and alice's own socket is still live + sees no echo: a subsequent message
        # broadcast to alice is the very next frame on alice's socket.
        env = _envelope("alice|bob", "bob", ["alice", "bob"])
        hub.broadcast_envelope("alice|bob", env)
        nxt = zws.receive_json()
        assert nxt["type"] == "message"
        assert nxt["envelope"]["msgId"] == env["msgId"]


def test_typing_frame_for_a_non_member_conv_is_ignored(ws_ctx):
    """A typing frame naming a conversation the sender is NOT a member of must NOT
    relay to anyone, and must NOT tear down the sender's socket."""
    app, store, hub = ws_ctx
    # carol is NOT a member of alice|bob.
    a = make_ws_harness(ws_ctx, "carol")
    s = make_ws_harness(ws_ctx, "bob")
    with a.ws_connect() as aws, s.ws_connect() as sws:
        assert aws.receive_json()["type"] == "presence"
        assert sws.receive_json()["type"] == "presence"
        # carol tries to signal typing in a conversation it does not belong to.
        aws.send_json({"type": "typing", "convId": "alice|bob"})
        # bob must receive NOTHING from that forged relay. Prove it: broadcast a
        # message bob IS entitled to; THAT is the next frame (the forged one never came).
        own = _envelope("alice|bob", "alice", ["alice", "bob"], seq=2)
        hub.broadcast_envelope("alice|bob", own)
        nxt = sws.receive_json()
        assert nxt["type"] == "message"
        assert nxt["envelope"]["msgId"] == own["msgId"]
        # carol's own socket stays open: a message carol IS entitled to still arrives.
        own_a = _envelope("alice|carol", "alice", ["alice", "carol"], seq=3)
        hub.broadcast_envelope("alice|carol", own_a)
        nxt_a = aws.receive_json()
        assert nxt_a["type"] == "message"
        assert nxt_a["envelope"]["msgId"] == own_a["msgId"]


def test_typing_frame_to_an_unknown_conv_is_ignored(ws_ctx):
    """A typing frame for a convId not in the 2-DM allowlist relays to no one and
    leaves the socket open."""
    app, store, hub = ws_ctx
    z = make_ws_harness(ws_ctx, "alice")
    with z.ws_connect() as zws:
        assert zws.receive_json()["type"] == "presence"
        zws.send_json({"type": "typing", "convId": "not|a-real-conv"})
        # Socket stays open: a legitimate broadcast still delivers.
        env = _envelope("alice|bob", "bob", ["alice", "bob"], seq=4)
        hub.broadcast_envelope("alice|bob", env)
        nxt = zws.receive_json()
        assert nxt["type"] == "message"
        assert nxt["envelope"]["msgId"] == env["msgId"]


def test_garbage_client_frame_is_ignored_socket_stays_open(ws_ctx):
    """A garbage / unknown client text frame (malformed JSON, or an unknown type) is
    a forward-compatible no-op — it must NOT relay anything and must NOT tear the
    socket down."""
    app, store, hub = ws_ctx
    z = make_ws_harness(ws_ctx, "alice")
    with z.ws_connect() as zws:
        assert zws.receive_json()["type"] == "presence"
        zws.send_text("}{ not json at all")  # malformed
        zws.send_json({"type": "unknown-future-thing", "x": 1})  # unknown type
        zws.send_json({"type": "typing"})  # missing convId
        zws.send_json({"type": "typing", "convId": 123})  # wrong convId type
        # The socket is still live after all the garbage: a broadcast still delivers.
        env = _envelope("alice|bob", "bob", ["alice", "bob"], seq=5)
        hub.broadcast_envelope("alice|bob", env)
        nxt = zws.receive_json()
        assert nxt["type"] == "message"
        assert nxt["envelope"]["msgId"] == env["msgId"]


def test_typing_relay_is_membership_unit_checked():
    """Unit-level: hub.relay_typing enqueues an ephemeral typing frame to the OTHER
    member only, never the sender, never a non-member, and never for an unknown conv.
    Returns the number of connections it reached."""
    import asyncio

    from securechat_server.ws import ConnectionHub, _Connection

    class _FakeWS:
        async def send_json(self, frame: dict) -> None:
            pass

        async def close(self, code: int = 1000) -> None:
            pass

    hub = ConnectionHub({"alice|bob": ("alice", "bob")})

    async def scenario() -> None:
        zc = _Connection("alice", "1.1.1.1", _FakeWS())
        sc = _Connection("bob", "2.2.2.2", _FakeWS())
        hub.add(zc)
        hub.add(sc)

        # alice typing in alice|bob -> reaches bob only (1 connection), not alice.
        reached = hub.relay_typing("alice|bob", "alice")
        assert reached == 1
        sframes = []
        while not sc.queue.empty():
            sframes.append(sc.queue.get_nowait())
        assert sframes == [{"type": "typing", "convId": "alice|bob", "userId": "alice"}]
        assert zc.queue.empty()  # the sender is never echoed

        # A non-member sender (carol) for alice|bob reaches no one.
        assert hub.relay_typing("alice|bob", "carol") == 0
        # An unknown conv reaches no one.
        assert hub.relay_typing("nope|nope", "alice") == 0

    asyncio.run(scenario())


# --------------------------------------------------------------------------- #
# Presence (online dot)                                                       #
# --------------------------------------------------------------------------- #
def test_presence_reports_online_on_connect(ws_ctx):
    app, store, hub = ws_ctx
    z = make_ws_harness(ws_ctx, "alice")
    with z.ws_connect() as ws:
        hello = ws.receive_json()
        assert hello["type"] == "presence"
        assert hello["online"] is True
        assert hello["userId"] == "alice"
    # After the socket closes the hub no longer counts alice as connected.
    assert not hub.is_online("alice")


# --------------------------------------------------------------------------- #
# Connection rate limit                                                       #
# --------------------------------------------------------------------------- #
def test_connection_rate_limit_refuses_excess_connections(ws_ctx_rate_limited):
    app, store, hub = ws_ctx_rate_limited  # max 2 concurrent connections / IP
    z = make_ws_harness(ws_ctx_rate_limited, "alice")
    import contextlib

    with contextlib.ExitStack() as stack:
        ws1 = stack.enter_context(z.ws_connect())
        assert ws1.receive_json()["type"] == "presence"
        ws2 = stack.enter_context(z.ws_connect())
        assert ws2.receive_json()["type"] == "presence"
        # The THIRD concurrent connection from the same IP is refused before accept.
        with pytest.raises(WebSocketDisconnect):
            with z.ws_connect() as ws3:
                ws3.receive_json()


# --------------------------------------------------------------------------- #
# F5: one-use browser ticket — reuse / expiry / binding                       #
# --------------------------------------------------------------------------- #
def test_f5_valid_one_use_ticket_connects(ws_ctx):
    """A freshly-minted ticket authenticates the WS handshake (the happy path)."""
    z = make_ws_harness(ws_ctx, "alice")
    with z.ws_connect() as ws:
        assert ws.receive_json()["type"] == "presence"


def test_f5_reused_ticket_is_rejected(ws_ctx):
    """A ticket is SINGLE-USE: consuming it once connects; the SAME token a second
    time is refused (closed before accept)."""
    app, store, hub = ws_ctx
    z = make_ws_harness(ws_ctx, "alice")
    ticket = z.mint_ws_ticket()
    hdrs = {"Origin": "https://securechat.tailnet.ts.net", "Sec-Fetch-Site": "same-origin"}
    # First use: connects.
    with z.client.websocket_connect(f"/ws?ticket={ticket}", headers=hdrs) as ws:
        assert ws.receive_json()["type"] == "presence"
    # Second use of the SAME ticket: rejected before accept.
    with pytest.raises(WebSocketDisconnect):
        with z.client.websocket_connect(f"/ws?ticket={ticket}", headers=hdrs) as ws2:
            ws2.receive_json()


def test_f5_expired_ticket_is_rejected(ws_ctx_ticket_expiry):
    """An expired ticket fails closed (closed before accept). Uses a short ticket
    TTL + a deterministic clock advanced past it."""
    ctx, clock = ws_ctx_ticket_expiry
    z = make_ws_harness(ctx, "alice")
    ticket = z.mint_ws_ticket()
    clock.advance(60.0)  # past the 30s ticket TTL
    hdrs = {"Origin": "https://securechat.tailnet.ts.net", "Sec-Fetch-Site": "same-origin"}
    with pytest.raises(WebSocketDisconnect):
        with z.client.websocket_connect(f"/ws?ticket={ticket}", headers=hdrs) as ws:
            ws.receive_json()


def test_f5_ticket_from_different_src_ip_is_rejected(ws_ctx):
    """A ticket bound to alice's source IP cannot be used from a DIFFERENT IP
    (closed before accept) — the ticket binds {session, user, src_ip, origin}."""
    app, store, hub = ws_ctx
    z = make_ws_harness(ws_ctx, "alice")
    ticket = z.mint_ws_ticket()
    # Connect from carol's source IP with alice's ticket: src_ip binding mismatch.
    other = TestClient(app, client=(ACCOUNT_IP["carol"], 12345))
    hdrs = {"Origin": "https://securechat.tailnet.ts.net", "Sec-Fetch-Site": "same-origin"}
    with pytest.raises(WebSocketDisconnect):
        with other.websocket_connect(f"/ws?ticket={ticket}", headers=hdrs) as ws:
            ws.receive_json()


def test_f5_no_ticket_is_closed_before_accept(ws_ctx):
    """No ticket at all -> closed before accept (the session token is NOT accepted
    on the WS path anymore; only a ticket is)."""
    z = make_ws_harness(ws_ctx, "alice")
    hdrs = {"Origin": "https://securechat.tailnet.ts.net", "Sec-Fetch-Site": "same-origin"}
    # Even passing the SESSION token as ?session= must NOT authenticate (replaced).
    with pytest.raises(WebSocketDisconnect):
        with z.client.websocket_connect(
            f"/ws?session={z.session_id}", headers=hdrs
        ) as ws:
            ws.receive_json()


# --------------------------------------------------------------------------- #
# WS analog of F1: a key rotation CONFIRM must revoke a live socket pinned to  #
# the superseded key (it keeps receiving pushes until disconnect otherwise).   #
# --------------------------------------------------------------------------- #
def _rotate_and_confirm(harness, db, user: str, seed: bytes) -> SigningKey:
    """Rotate `user` to a brand-new key (old-key-signed) over the REST API, then
    CONFIRM it out of band (the operator action `db.confirm_key`, which repoints
    `identity.ed25519_pub`). Mirrors the F1 REST test exactly. Returns the NEW
    SigningKey so a caller can re-authenticate against the rotated key."""
    new_sk = SigningKey.generate()
    new_sign_pub = b64(bytes(new_sk.verify_key))
    new_box_pub = make_box_pub(b"ws-rot-box-" + seed)
    new_key_id = compute_key_id(new_sign_pub, new_box_pub)
    body = {
        "bundle": {
            "userId": user,
            "boxPub": new_box_pub,
            "signPub": new_sign_pub,
            "keyId": new_key_id,
        },
        "wrapped": {
            "userId": user,
            "kdfSalt": b64(b"salt-rot-" + seed),
            "kdfOps": 2,
            "kdfMem": 268435456,
            "kdfAlg": 2,
            "nonce": b64(b"nonce-rot-" + seed),
            "ciphertext": b64(b"wrapped-rot-" + seed),
        },
        "oldKeySignature": b64(harness.sign_key.sign(new_key_id.encode()).signature),
    }
    assert harness.post("/identity/rotate", json=body).status_code == 200
    db.confirm_key(user, new_key_id)  # repoints identity.ed25519_pub to the new key
    return new_sk


def test_live_socket_revoked_after_pinned_key_rotation(ws_ctx):
    """A WS connection pinned to the OLD sign key must stop receiving pushes once a
    rotation is CONFIRMED (the pinned identity key changed) — the WS analog of F1.

    Otherwise the already-accepted socket, filtered only by membership, keeps
    receiving the conversation's envelopes until it happens to disconnect, even
    though the key it authenticated under has been superseded (revoked)."""
    app, store, hub = ws_ctx
    db = db_from_app(app)
    z = make_ws_harness(ws_ctx, "alice")  # session + identity pinned to key1
    with z.ws_connect() as ws:
        assert ws.receive_json()["type"] == "presence"

        # Out-of-band: rotate alice's key and CONFIRM it -> identity.ed25519_pub now
        # points at a DIFFERENT key than the live socket pinned at accept time.
        _rotate_and_confirm(z, db, "alice", b"revoke")

        # Broadcasting to alice|bob must NOT reach the stale socket: it belongs to a
        # superseded key and must be closed + removed instead of delivered to.
        env = _envelope("alice|bob", "bob", ["alice", "bob"])
        hub.broadcast_envelope("alice|bob", env)

        # The stale socket receives the CLOSE, never the envelope. The TestClient
        # surfaces a server-side close on the next receive as WebSocketDisconnect.
        with pytest.raises(WebSocketDisconnect):
            ws.receive_json()

    # The hub no longer tracks the revoked socket (it was removed on broadcast).
    assert not hub.is_online("alice")


def test_fresh_socket_with_current_key_still_receives_after_rotation(ws_ctx):
    """After a rotation is confirmed, a FRESHLY-connected socket (new ticket, new
    session, pinned to the CURRENT key) DOES receive pushes — revocation only
    targets sockets pinned to the superseded key, not the rotated account."""
    app, store, hub = ws_ctx
    db = db_from_app(app)
    z = make_ws_harness(ws_ctx, "alice")  # session + identity pinned to key1
    # Rotate + confirm BEFORE connecting, then re-authenticate with the NEW key so
    # the fresh session/socket is pinned to the now-current pinned key.
    new_sk = _rotate_and_confirm(z, db, "alice", b"fresh")
    z.sign_key = new_sk
    z.authenticate()  # new verified session, sign_pub == the current pinned key

    with z.ws_connect() as ws:
        assert ws.receive_json()["type"] == "presence"
        env = _envelope("alice|bob", "bob", ["alice", "bob"])
        hub.broadcast_envelope("alice|bob", env)
        msg = ws.receive_json()
        assert msg["type"] == "message"
        assert msg["convId"] == "alice|bob"
        assert msg["envelope"]["msgId"] == env["msgId"]


def test_revocation_does_not_corrupt_ip_rate_limit_count(ws_ctx):
    """Revoking a stale-key socket removes it from the hub ONCE for rate-limit
    accounting: the broadcast-time remove + the serve-loop teardown remove must not
    double-decrement the per-IP count (which would let the IP exceed its cap)."""
    app, store, hub = ws_ctx
    db = db_from_app(app)
    z = make_ws_harness(ws_ctx, "alice")
    with z.ws_connect() as ws:
        assert ws.receive_json()["type"] == "presence"
        ip = ACCOUNT_IP["alice"]
        assert hub.ip_count(ip) == 1  # exactly one live connection counted
        _rotate_and_confirm(z, db, "alice", b"ipcount")
        hub.broadcast_envelope("alice|bob", _envelope("alice|bob", "bob", ["alice", "bob"]))
        with pytest.raises(WebSocketDisconnect):
            ws.receive_json()
    # After both the broadcast-time revoke-remove AND the teardown remove, the IP
    # count is back to exactly 0 — never negative (no double-decrement underflow).
    assert hub.ip_count(ACCOUNT_IP["alice"]) == 0


def test_normal_broadcast_still_delivers_without_rotation(ws_ctx):
    """Regression: with NO rotation, the live re-validation is a no-op and a normal
    broadcast still delivers to the connected member (the common path)."""
    app, store, hub = ws_ctx
    z = make_ws_harness(ws_ctx, "alice")
    with z.ws_connect() as ws:
        assert ws.receive_json()["type"] == "presence"
        env = _envelope("alice|bob", "bob", ["alice", "bob"], seq=7)
        hub.broadcast_envelope("alice|bob", env)
        msg = ws.receive_json()
        assert msg["type"] == "message"
        assert msg["envelope"]["msgId"] == env["msgId"]
    assert not hub.is_online("alice")


def test_queued_frame_not_sent_after_rotation_revokes_socket():
    """Queued-frame race (WS analog of Finding F1 at the SEND boundary): a frame
    enqueued for a socket BEFORE that socket's key rotation is confirmed must NOT
    be drained and delivered afterwards. `broadcast_envelope` checks staleness at
    ENQUEUE time, but the send-pump must re-check AFTER it dequeues — otherwise a
    frame already on the queue when a rotation lands is still pushed to the now-
    superseded socket. The pump must instead close (1008) + remove and stop."""
    import asyncio

    from securechat_server.ws import _CLOSE_POLICY, ConnectionHub, _Connection
    from starlette.websockets import WebSocketState

    sent: list[dict] = []
    closed: list[int] = []

    class _FakeWS:
        application_state = WebSocketState.CONNECTED

        async def send_json(self, frame: dict) -> None:
            sent.append(frame)

        async def close(self, code: int = 1000) -> None:
            closed.append(code)

    # The live-revocation oracle: alice's pinned key starts as "K1"; flipping it to
    # "K2" simulates a CONFIRMED rotation that supersedes the socket pinned to "K1".
    pinned = {"alice": "K1"}
    hub = ConnectionHub(
        {"alice|bob": ("alice", "bob")},
        current_sign_pub=lambda uid: pinned.get(uid),
    )

    async def scenario() -> None:
        conn = _Connection("alice", "1.2.3.4", _FakeWS(), sign_pub="K1")
        hub.add(conn)
        # A frame is enqueued while the socket is STILL current (not stale).
        conn.queue.put_nowait(
            {
                "type": "message",
                "convId": "alice|bob",
                "envelope": _envelope("alice|bob", "bob", ["alice", "bob"]),
            }
        )
        # Out-of-band, alice rotates + confirms: the pinned key is now "K2", so the
        # already-queued frame's target socket (pinned "K1") is now stale.
        pinned["alice"] = "K2"
        # One pump pass. A correct pump revokes + returns; the buggy pump sends the
        # frame then blocks on the empty queue (hence the timeout guard + asserts).
        try:
            await asyncio.wait_for(hub.run_send_pump(conn), timeout=0.5)
        except asyncio.TimeoutError:
            pass

    asyncio.run(scenario())

    assert sent == []  # the pre-queued frame was NOT delivered to the revoked socket
    assert closed == [_CLOSE_POLICY]  # the stale socket was closed (1008 policy)
    assert not hub.is_online("alice")  # and removed from the hub


# --------------------------------------------------------------------------- #
# Keepalive (stop the idle-socket churn)                                       #
# --------------------------------------------------------------------------- #
def test_keepalive_pumper_enqueues_ping_frames_at_the_interval():
    """An idle authenticated socket must stay open across multi-minute idle. The
    hub runs a per-connection keepalive pumper that periodically ENQUEUES an
    application-level `{"type":"ping"}` frame (drained by the same send-pump, so it
    is event-loop-safe and respects the live-revocation re-check). This keeps app-
    layer traffic flowing so an idle browser/intermediary never closes the socket.

    We drive the pumper directly with a tiny interval and assert it enqueues pings
    until the connection is removed (the loop stops when the socket is gone)."""
    import asyncio

    from securechat_server.ws import ConnectionHub, _Connection

    class _FakeWS:
        async def send_json(self, frame: dict) -> None:  # not used here
            pass

        async def close(self, code: int = 1000) -> None:
            pass

    hub = ConnectionHub({"alice|bob": ("alice", "bob")})

    async def scenario() -> None:
        conn = _Connection("alice", "1.2.3.4", _FakeWS())
        hub.add(conn)
        pump = asyncio.ensure_future(
            hub.run_keepalive_pumper(conn, interval_s=0.01)
        )
        # Let a few intervals elapse, then tear the connection down so the loop ends.
        await asyncio.sleep(0.05)
        hub.remove(conn)
        await asyncio.sleep(0.02)
        pump.cancel()
        try:
            await pump
        except asyncio.CancelledError:
            pass
        # Drain whatever pings were enqueued.
        frames = []
        while not conn.queue.empty():
            frames.append(conn.queue.get_nowait())
        assert frames, "keepalive pumper enqueued at least one ping frame"
        assert all(f.get("type") == "ping" for f in frames)

    asyncio.run(scenario())


def test_keepalive_pumper_stops_when_connection_removed():
    """The keepalive loop must terminate once the connection leaves the hub, so a
    closed socket never strands a forever-looping task."""
    import asyncio

    from securechat_server.ws import ConnectionHub, _Connection

    class _FakeWS:
        async def send_json(self, frame: dict) -> None:
            pass

        async def close(self, code: int = 1000) -> None:
            pass

    hub = ConnectionHub({"alice|bob": ("alice", "bob")})

    async def scenario() -> bool:
        conn = _Connection("alice", "1.2.3.4", _FakeWS())
        hub.add(conn)
        hub.remove(conn)  # gone before the first tick
        # With the connection absent the pumper must RETURN on its own (not hang).
        await asyncio.wait_for(
            hub.run_keepalive_pumper(conn, interval_s=0.01), timeout=0.5
        )
        return True

    assert asyncio.run(scenario()) is True


# --------------------------------------------------------------------------- #
# fixtures (local to this module — wire the api + ws routers together)        #
# --------------------------------------------------------------------------- #
def _make(**kw):
    app, store, db, dbpath, hub = build_ws_app(**kw)
    return (app, store, hub), (app, store, db, dbpath, hub)


@pytest.fixture()
def ws_ctx():
    ctx, full = _make()
    app, store, db, dbpath, hub = full
    try:
        yield ctx
    finally:
        db.close()
        os.unlink(dbpath)


@pytest.fixture()
def ws_ctx_rate_limited():
    ctx, full = _make(max_connections_per_ip=2)
    app, store, db, dbpath, hub = full
    try:
        yield ctx
    finally:
        db.close()
        os.unlink(dbpath)


@pytest.fixture()
def ws_ctx_ticket_expiry():
    """A WS app with a SHORT ticket TTL + a deterministic clock so the expired-
    ticket test (F5) can advance past the TTL without sleeping. Yields (ctx, clock).

    NB: `time_fn` also drives SESSION timing, so keep the session TTL comfortably
    larger than the clock advance (default 1800s vs a 60s advance)."""
    clock = FakeClock()
    app, store, db, dbpath, hub = build_ws_app(
        api_kwargs={"time_fn": clock, "ws_ticket_ttl_s": 30.0}
    )
    ctx = (app, store, hub)
    try:
        yield ctx, clock
    finally:
        db.close()
        os.unlink(dbpath)
