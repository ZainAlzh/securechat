# server/tests/test_membership.py
"""Tests for the membership-enforced REST API (Task 2.5, spec §7 / amendments B4, B8).

This is the integration task: it wires Tailscale identity (Task 2.2 /
`resolve_account`), the Ed25519 possession challenge (Task 2.3 / `ChallengeStore`),
and the origin guard (Task 2.4 / `check_origin`) into FastAPI routes.

Security properties asserted here (the whole point of the task):

  * AUTH GATES EVERYTHING (B4): every route except static assets + the
    challenge-issue endpoint needs a resolved tailnet identity AND a verified
    Ed25519 challenge AND the origin guard. An unauthenticated caller gets 401;
    a wrong-origin write gets 403.
  * AUTHZ (B8): the `sender` is derived from the AUTHENTICATED SESSION, never the
    request body; the canonical conv id is validated against the fixed 2-DM
    allowlist (`alice|bob`, `alice|carol`); the envelope's `sealed` recipient set
    must EXACTLY equal the two conversation members.
  * MEMBERSHIP: a non-member reading another DM's messages gets 403 and NO
    ciphertext leaks in the body. carol cannot read alice|bob.
  * IDENTITY init-once (H4): `POST /identity/init` is accepted once then locked.
  * CONTACTS: owner -> [bob, carol]; each contractor -> [alice] only, with pinned
    public bundles + keyId.

Shared fixtures (the wired app + the challenge-handshake Harness + fake whois)
live in `conftest.py`.
"""

from __future__ import annotations

from fastapi.testclient import TestClient
from nacl.signing import SigningKey

from _securechat_testkit import (  # type: ignore[import-not-found]
    WRITE_HEADERS,
    Harness,
    b64,
    make_harness,
    public_bundle,
    wrapped_keys,
)

# `app_ctx` is auto-discovered as a fixture from conftest.


def _envelope(conv_id: str, sender: str, recipients: list[str], seq: int = 1) -> dict:
    return {
        "v": 1,
        "convId": conv_id,
        "msgId": f"m-{conv_id}-{seq}",
        "senderId": sender,
        "senderKeyId": b64(b"keyid-" + sender.encode()),
        "seq": seq,
        "sealed": {r: f"ct_for_{r}" for r in recipients},
        "signature": "sig-b64",
    }


# --------------------------------------------------------------------------- #
# B4: auth gates everything                                                    #
# --------------------------------------------------------------------------- #
def test_unauthenticated_request_is_rejected(app_ctx):
    app, store = app_ctx
    h = Harness(app, store, "alice")  # no handshake
    r = h.get("/me")
    assert r.status_code == 401
    assert "ct_" not in r.text


def test_challenge_issue_endpoint_is_the_only_ungated_route(app_ctx):
    app, store = app_ctx
    h = Harness(app, store, "alice")
    # The issue endpoint is reachable without a prior session.
    r = h.client.post("/auth/challenge", headers=WRITE_HEADERS)
    assert r.status_code == 200
    assert "sessionId" in r.json() and "nonce" in r.json()


def test_unknown_tailnet_identity_cannot_get_a_challenge(app_ctx):
    app, store = app_ctx
    # A source IP the fake whois maps to an unknown login.
    client = TestClient(app, client=("100.99.99.99", 5555))
    r = client.post("/auth/challenge", headers=WRITE_HEADERS)
    assert r.status_code == 401


def test_self_ip_is_rejected_at_challenge(app_ctx):
    app, store = app_ctx
    client = TestClient(app, client=("100.64.0.1", 5555))  # relay-host's own IP
    r = client.post("/auth/challenge", headers=WRITE_HEADERS)
    assert r.status_code == 401


# --------------------------------------------------------------------------- #
# GET /me + identity init-once (H4)                                            #
# --------------------------------------------------------------------------- #
def test_me_reports_account_and_init_state(app_ctx):
    h = make_harness(app_ctx, "alice", init=False)
    r = h.get("/me")
    assert r.status_code == 200
    body = r.json()
    assert body["userId"] == "alice"
    assert body["role"] == "owner"
    assert body["initialized"] is False
    # after init it flips true
    assert h.init_identity().status_code == 200
    body2 = h.get("/me").json()
    assert body2["initialized"] is True


def test_identity_init_is_accepted_once_then_locked(app_ctx):
    h = make_harness(app_ctx, "alice", init=False)
    assert h.init_identity().status_code == 200
    # A second init for the same account is rejected (locked — spec H4).
    r2 = h.init_identity()
    assert r2.status_code == 409


def test_identity_init_rejects_mismatched_userid(app_ctx):
    # The bundle/wrapped userId must match the authenticated session (B8).
    h = make_harness(app_ctx, "bob", authed=True, init=False)
    bad = {
        "bundle": public_bundle(h.sign_key, "alice"),  # claims to be alice
        "wrapped": wrapped_keys("alice"),
    }
    r = h.post("/identity/init", json=bad)
    assert r.status_code in (400, 403)


def test_get_wrapped_returns_own_blob_only(app_ctx):
    h = make_harness(app_ctx, "carol")
    r = h.get("/identity/me/wrapped")
    assert r.status_code == 200
    body = r.json()
    assert body["userId"] == "carol"
    assert "ciphertext" in body and "kdfSalt" in body


# --------------------------------------------------------------------------- #
# GET /contacts                                                                #
# --------------------------------------------------------------------------- #
def test_owner_contacts_are_both_contractors(app_ctx):
    # Provision all three identities so contacts carry pinned bundles.
    make_harness(app_ctx, "bob")
    make_harness(app_ctx, "carol")
    z = make_harness(app_ctx, "alice")
    r = z.get("/contacts")
    assert r.status_code == 200
    contacts = r.json()["contacts"]
    ids = sorted(c["userId"] for c in contacts)
    assert ids == ["bob", "carol"]
    # Each carries the pinned public bundle + keyId.
    for c in contacts:
        assert {"userId", "boxPub", "signPub", "keyId"} <= set(c)


def test_contractor_contacts_are_owner_only(app_ctx):
    make_harness(app_ctx, "alice")
    bob = make_harness(app_ctx, "bob")
    r = bob.get("/contacts")
    assert r.status_code == 200
    contacts = r.json()["contacts"]
    ids = [c["userId"] for c in contacts]
    # A contractor sees ONLY the owner, never the other contractor.
    assert ids == ["alice"]


# --------------------------------------------------------------------------- #
# Messages: membership + B8 authz hardening                                    #
# --------------------------------------------------------------------------- #
def test_post_and_get_messages_round_trip_for_members(app_ctx):
    make_harness(app_ctx, "bob")
    z = make_harness(app_ctx, "alice")
    env = _envelope("alice|bob", "alice", ["alice", "bob"], seq=1)
    r = z.post("/conversations/alice|bob/messages", json={"envelope": env})
    assert r.status_code in (200, 201), r.text
    got = z.get("/conversations/alice|bob/messages?since=0")
    assert got.status_code == 200
    rows = got.json()["messages"]
    assert [m["msgId"] for m in rows] == ["m-alice|bob-1"]


def test_member_opening_empty_conversation_gets_empty_list_not_403(app_ctx):
    # A member opening an allowlisted DM that has NO messages yet (the conversation
    # row does not exist) must get an EMPTY list, not 403. The client syncs on open
    # BEFORE the first send; a spurious 403 there corrupts its message-chain state and
    # the first attachment-bearing message is dropped. Membership is proven against
    # the fixed allowlist, so no rows can leak (there are none).
    z = make_harness(app_ctx, "alice")
    got = z.get("/conversations/alice|carol/messages?since=0")
    assert got.status_code == 200, got.text
    assert got.json()["messages"] == []
    # A genuine NON-member is still rejected (the allowlist check fires first).
    carol = make_harness(app_ctx, "carol")
    denied = carol.get("/conversations/alice|bob/messages?since=0")
    assert denied.status_code == 403


def test_sender_key_id_round_trips(app_ctx):
    # Finding 1 (CRITICAL): senderKeyId is part of the signed Envelope and a
    # recipient needs it to pick the right pinned bundle and verify the detached
    # Ed25519 signature. It MUST round-trip POST -> GET unchanged (it was being
    # silently dropped: no DB column, not threaded, not emitted by _msg_out).
    make_harness(app_ctx, "bob")
    z = make_harness(app_ctx, "alice")
    env = _envelope("alice|bob", "alice", ["alice", "bob"], seq=1)
    posted_key_id = env["senderKeyId"]
    r = z.post("/conversations/alice|bob/messages", json={"envelope": env})
    assert r.status_code in (200, 201), r.text
    rows = z.get("/conversations/alice|bob/messages?since=0").json()["messages"]
    assert len(rows) == 1
    # The exact senderKeyId that was POSTed comes back on GET.
    assert rows[0]["senderKeyId"] == posted_key_id


def test_carol_cannot_read_alice_bob_dm(app_ctx):
    # alice<->bob message exists
    make_harness(app_ctx, "bob")
    z = make_harness(app_ctx, "alice")
    env = _envelope("alice|bob", "alice", ["alice", "bob"], seq=1)
    assert z.post(
        "/conversations/alice|bob/messages", json={"envelope": env}
    ).status_code in (200, 201)

    carol = make_harness(app_ctx, "carol")
    r = carol.get("/conversations/alice|bob/messages?since=0")
    assert r.status_code == 403  # not a member
    assert "ct_" not in r.text  # NO ciphertext leaks


def test_carol_cannot_post_to_alice_bob_dm(app_ctx):
    make_harness(app_ctx, "bob")
    make_harness(app_ctx, "alice")
    carol = make_harness(app_ctx, "carol")
    env = _envelope("alice|bob", "carol", ["alice", "bob"], seq=1)
    r = carol.post("/conversations/alice|bob/messages", json={"envelope": env})
    assert r.status_code == 403


def test_sender_is_derived_from_session_not_body(app_ctx):
    # bob posts but LIES senderId=alice in the body. Finding F6: a body senderId
    # that disagrees with the authenticated session is now rejected FAST (400)
    # before storage, so the stored (session-derived) senderId can never disagree
    # with the signed payload's senderId. (Previously the server silently used the
    # session sender; F6 hardens that to fail-closed.)
    z = make_harness(app_ctx, "alice")
    bob = make_harness(app_ctx, "bob")
    lying = _envelope("alice|bob", "alice", ["alice", "bob"], seq=1)  # lies: senderId=alice
    r = bob.post("/conversations/alice|bob/messages", json={"envelope": lying})
    assert r.status_code == 400, r.text

    # The HONEST path (senderId == session) stores, and the stored sender is the
    # AUTHENTICATED session of the poster (bob), proving the body is not trusted.
    honest = _envelope("alice|bob", "bob", ["alice", "bob"], seq=1)
    r2 = bob.post("/conversations/alice|bob/messages", json={"envelope": honest})
    assert r2.status_code in (200, 201), r2.text
    rows = z.get("/conversations/alice|bob/messages?since=0").json()["messages"]
    assert rows[0]["senderId"] == "bob"


def test_conv_id_must_be_in_the_2dm_allowlist(app_ctx):
    z = make_harness(app_ctx, "alice")
    # bob|carol is not an allowed conversation (no owner) — reject.
    env = _envelope("bob|carol", "alice", ["bob", "carol"], seq=1)
    r = z.post("/conversations/bob|carol/messages", json={"envelope": env})
    assert r.status_code in (400, 403)


def test_sealed_recipients_must_equal_conversation_members(app_ctx):
    make_harness(app_ctx, "bob")
    z = make_harness(app_ctx, "alice")
    # sealed is missing bob's copy -> reject (must equal {alice, bob}).
    env = _envelope("alice|bob", "alice", ["alice"], seq=1)
    r = z.post("/conversations/alice|bob/messages", json={"envelope": env})
    assert r.status_code == 400

    # sealed has an extra (foreign) recipient -> reject.
    env2 = _envelope("alice|bob", "alice", ["alice", "bob", "carol"], seq=2)
    r2 = z.post("/conversations/alice|bob/messages", json={"envelope": env2})
    assert r2.status_code == 400


def test_envelope_convid_must_match_path(app_ctx):
    make_harness(app_ctx, "bob")
    z = make_harness(app_ctx, "alice")
    env = _envelope("alice|carol", "alice", ["alice", "carol"], seq=1)  # mismatched convId
    r = z.post("/conversations/alice|bob/messages", json={"envelope": env})
    assert r.status_code == 400


def test_extra_fields_are_forbidden(app_ctx):
    # Pydantic extra='forbid' (B11): an unexpected top-level field is rejected.
    z = make_harness(app_ctx, "alice")
    r = z.post(
        "/conversations/alice|bob/messages",
        json={"envelope": _envelope("alice|bob", "alice", ["alice", "bob"]), "evil": 1},
    )
    assert r.status_code == 422


# --------------------------------------------------------------------------- #
# Finding 2: server-side session lifetime (no unbounded growth / stale reuse)  #
# --------------------------------------------------------------------------- #
def test_stale_verified_session_is_rejected_after_idle_ttl():
    # A verified session must expire after its idle TTL so the `sessions` dict
    # cannot grow forever and a captured session token cannot be reused
    # indefinitely (Finding 2). An injectable clock lets us advance time exactly.
    from _securechat_testkit import FakeClock, build_app  # type: ignore[import-not-found]

    clock = FakeClock()
    app, store, db, path = build_app(session_ttl_s=100.0, time_fn=clock)
    try:
        h = make_harness((app, store), "alice")  # authenticate + init at t=0
        assert h.get("/me").status_code == 200
        # Within the idle TTL the session still works.
        clock.advance(50.0)
        assert h.get("/me").status_code == 200
        # Past the idle TTL (measured from the last use) the session is gone -> 401.
        clock.advance(101.0)
        r = h.get("/me")
        assert r.status_code == 401
    finally:
        db.close()
        import os

        os.unlink(path)


def test_unverified_session_is_pruned_after_challenge_ttl():
    # A never-verified challenge session (issued but the browser never answered)
    # must be evictable so unanswered challenges cannot accumulate (Finding 2).
    from _securechat_testkit import (  # type: ignore[import-not-found]
        ACCOUNT_IP,
        WRITE_HEADERS,
        FakeClock,
        build_app,
    )
    from fastapi.testclient import TestClient

    clock = FakeClock()
    app, store, db, path = build_app(session_ttl_s=100.0, time_fn=clock)
    try:
        client = TestClient(app, client=(ACCOUNT_IP["alice"], 12345))
        # Mint a challenge session but never verify it.
        r = client.post("/auth/challenge", headers=WRITE_HEADERS)
        assert r.status_code == 200
        sid = r.json()["sessionId"]
        sessions = app.state.sessions  # test-only handle to the session table
        assert sid in sessions
        # Advance well past the challenge TTL; issuing a new challenge prunes the
        # stale, never-verified session.
        clock.advance(1000.0)
        r2 = client.post("/auth/challenge", headers=WRITE_HEADERS)
        assert r2.status_code == 200
        assert sid not in sessions  # the abandoned session was evicted
    finally:
        db.close()
        import os

        os.unlink(path)


# --------------------------------------------------------------------------- #
# Finding 3: identity_init must pin the key whose possession was just proven    #
# --------------------------------------------------------------------------- #
def test_init_bundle_signpub_must_equal_verified_session_key(app_ctx):
    # On a first login the possession challenge is verified against the verify-body
    # signPub. identity_init must then pin THAT SAME key — pinning a different
    # bundle.signPub would lock the account to a key whose possession was never
    # proven, at the one irreversible init moment (Finding 3, spec C2/B4).
    h = make_harness(app_ctx, "alice", init=False)  # authenticated, not yet init'd
    bundle = public_bundle(h.sign_key, "alice")
    # Tamper: swap in a DIFFERENT signPub than the one the challenge proved.
    other = SigningKey.generate()
    bundle["signPub"] = b64(bytes(other.verify_key))
    r = h.post(
        "/identity/init",
        json={"bundle": bundle, "wrapped": wrapped_keys("alice")},
    )
    assert r.status_code == 403
    # And the account stays UN-initialized (nothing was pinned).
    assert h.get("/me").json()["initialized"] is False


# --------------------------------------------------------------------------- #
# B4: origin guard on writes                                                   #
# --------------------------------------------------------------------------- #
def test_write_with_foreign_origin_is_rejected(app_ctx):
    z = make_harness(app_ctx, "alice")
    env = _envelope("alice|bob", "alice", ["alice", "bob"])
    r = z.client.post(
        "/conversations/alice|bob/messages",
        headers={
            z.SESSION_HEADER: z.session_id,
            "Origin": "https://evil.example.com",
            "Sec-Fetch-Site": "same-origin",
            "X-SecureChat": "1",
        },
        json={"envelope": env},
    )
    assert r.status_code == 403
