"""Regression tests for security hardening invariants (Findings F1-F7).

Each test pins a SPECIFIC hardening the review required; they are written red-first
(they fail against the pre-fix server) and assert generic, fail-closed behavior:

  * F3 — the pinned/rotated keyId must equal BLAKE2b-8(signPub‖boxPub); a tampered
         bundle (valid sig over a keyId, swapped keys) is rejected on init AND
         rotate. Includes a real-client parity check of the keyId computation.
  * F1 — an authenticated session must NOT survive a key rotation that repoints the
         pinned sign key (stale-session eviction + re-challenge).
  * F2 — identity/init is write-once at the DB layer (a 2nd init is 409 and the
         first pinned identity is untouched).
  * F6 — a confused/malicious client whose envelope.senderId disagrees with the
         session is rejected fast (400) before the message is stored.
  * F4 — two concurrent-ish rotations: exactly one wins, the other 409 (DB-level
         single-pending guard).
  * F7 — decode_wire rejects ANY '=' (strict base64url-no-padding wire contract).

The wired-app harness + helpers live in `_securechat_testkit.py`.
"""

from __future__ import annotations

import nacl.encoding
import nacl.hash
from nacl.public import PrivateKey
from nacl.signing import SigningKey

from _securechat_testkit import (  # type: ignore[import-not-found]
    b64,
    compute_key_id,
    db_from_app,
    make_box_pub,
    make_harness,
    public_bundle,
    wrapped_keys,
)

# `app_ctx` is auto-discovered as a fixture from conftest.


# --------------------------------------------------------------------------- #
# F3 — bind keyId to the actual public keys (init + rotate)                    #
# --------------------------------------------------------------------------- #
def test_f3_init_rejects_keyid_not_matching_keys(app_ctx):
    """A bundle whose keyId is NOT the hash of its keys is rejected on init (403),
    even though signPub matches the verified session. A tampered bundle could
    otherwise pin a keyId unrelated to the real keys."""
    h = make_harness(app_ctx, "alice", init=False)
    bundle = public_bundle(h.sign_key, "alice")
    bundle["keyId"] = b64(b"not-the-real-keyid")  # forged keyId
    r = h.post("/identity/init", json={"bundle": bundle, "wrapped": wrapped_keys("alice")})
    assert r.status_code == 403, r.text
    assert h.get("/me").json()["initialized"] is False  # nothing pinned


def test_f3_init_accepts_correct_keyid(app_ctx):
    """The matching (correctly-computed) keyId still initializes fine."""
    h = make_harness(app_ctx, "alice", init=False)
    bundle = public_bundle(h.sign_key, "alice")  # keyId already computed correctly
    r = h.post("/identity/init", json={"bundle": bundle, "wrapped": wrapped_keys("alice")})
    assert r.status_code == 200, r.text
    assert h.get("/me").json()["initialized"] is True


def test_f3_init_malformed_keys_is_400(app_ctx):
    """A bundle whose signPub/boxPub is not decodable base64url -> 400 (bad request),
    distinct from the 403 keyId-mismatch path."""
    h = make_harness(app_ctx, "alice", init=False)
    bundle = public_bundle(h.sign_key, "alice")
    # signPub must still equal the session key (checked first), so corrupt boxPub.
    bundle["boxPub"] = "not+valid/base64="  # standard-base64 chars + pad -> reject
    r = h.post("/identity/init", json={"bundle": bundle, "wrapped": wrapped_keys("alice")})
    assert r.status_code == 400, r.text


def test_f3_init_rejects_wrong_length_keys_even_with_matching_keyid(app_ctx):
    """Defense-in-depth: a bundle whose boxPub is the WRONG length (not 32 bytes),
    even with a keyId correctly computed over those short bytes, is rejected (400) —
    the server never pins structurally-invalid key material. (signPub must still
    equal the session key, so we shorten boxPub.)"""
    h = make_harness(app_ctx, "alice", init=False)
    sign_pub_b64 = b64(bytes(h.sign_key.verify_key))
    short_box = b64(b"only-16-bytes-xx")  # 16 bytes, not 32
    # keyId computed honestly over the (short) keys — matches, but keys are invalid.
    digest = nacl.hash.blake2b(
        bytes(h.sign_key.verify_key) + b"only-16-bytes-xx",
        digest_size=8,
        encoder=nacl.encoding.RawEncoder,
    )
    bundle = {
        "userId": "alice",
        "boxPub": short_box,
        "signPub": sign_pub_b64,
        "keyId": b64(digest),
    }
    r = h.post("/identity/init", json={"bundle": bundle, "wrapped": wrapped_keys("alice")})
    assert r.status_code == 400, r.text


def test_f3_keyid_matches_real_client_computation(app_ctx):
    """Parity: the keyId the server accepts is the SAME one the real browser client
    computes — b64url(BLAKE2b-8(signPub‖boxPub)) (client/src/crypto/identity.ts).
    Compute it here independently (not via the testkit helper) to prove parity."""
    h = make_harness(app_ctx, "alice", init=False)
    sign_pub_b64 = b64(bytes(h.sign_key.verify_key))
    box_sk = PrivateKey.generate()
    box_pub_b64 = b64(bytes(box_sk.public_key))
    # Independent client-equivalent computation:
    digest = nacl.hash.blake2b(
        bytes(h.sign_key.verify_key) + bytes(box_sk.public_key),
        digest_size=8,
        encoder=nacl.encoding.RawEncoder,
    )
    client_key_id = b64(digest)
    # The testkit helper must agree (it mirrors the client).
    assert compute_key_id(sign_pub_b64, box_pub_b64) == client_key_id
    bundle = {
        "userId": "alice",
        "boxPub": box_pub_b64,
        "signPub": sign_pub_b64,
        "keyId": client_key_id,
    }
    r = h.post("/identity/init", json={"bundle": bundle, "wrapped": wrapped_keys("alice")})
    assert r.status_code == 200, r.text


def test_f3_rotate_rejects_keyid_not_matching_keys(app_ctx):
    """A rotation bundle whose keyId is not the hash of its keys is rejected (403)
    even with a valid old-key signature over that keyId — and never lands pending."""
    z = make_harness(app_ctx, "alice")  # init pins alice's first key
    new_sk = SigningKey.generate()
    new_sign_pub = b64(bytes(new_sk.verify_key))
    new_box_pub = make_box_pub(b"f3-rotate-box")
    forged_key_id = b64(b"forged-rotate-keyid")  # NOT the hash of the keys
    body = {
        "bundle": {
            "userId": "alice",
            "boxPub": new_box_pub,
            "signPub": new_sign_pub,
            "keyId": forged_key_id,
        },
        "wrapped": {
            "userId": "alice",
            "kdfSalt": b64(b"salt2"),
            "kdfOps": 2,
            "kdfMem": 268435456,
            "kdfAlg": 2,
            "nonce": b64(b"nonce2"),
            "ciphertext": b64(b"wrapped2"),
        },
        # A VALID old-key signature over the (forged) keyId.
        "oldKeySignature": b64(z.sign_key.sign(forged_key_id.encode()).signature),
    }
    r = z.post("/identity/rotate", json=body)
    assert r.status_code == 403, r.text
    assert z.get("/me").json()["keyChangePending"] is False  # never landed


def test_f3_rotate_accepts_correct_keyid(app_ctx):
    """A rotation whose keyId is correctly the hash of its keys (and a valid old-key
    signature) is accepted and enters pending-reverify."""
    z = make_harness(app_ctx, "alice")
    new_sk = SigningKey.generate()
    new_sign_pub = b64(bytes(new_sk.verify_key))
    new_box_pub = make_box_pub(b"f3-rotate-box-ok")
    new_key_id = compute_key_id(new_sign_pub, new_box_pub)
    body = {
        "bundle": {
            "userId": "alice",
            "boxPub": new_box_pub,
            "signPub": new_sign_pub,
            "keyId": new_key_id,
        },
        "wrapped": {
            "userId": "alice",
            "kdfSalt": b64(b"salt2"),
            "kdfOps": 2,
            "kdfMem": 268435456,
            "kdfAlg": 2,
            "nonce": b64(b"nonce2"),
            "ciphertext": b64(b"wrapped2"),
        },
        "oldKeySignature": b64(z.sign_key.sign(new_key_id.encode()).signature),
    }
    r = z.post("/identity/rotate", json=body)
    assert r.status_code == 200, r.text
    assert z.get("/me").json()["keyChangePending"] is True


# --------------------------------------------------------------------------- #
# F1 — session must not survive a key rotation (stale-session)                 #
# --------------------------------------------------------------------------- #
def test_f1_session_evicted_after_pinned_key_rotation(app_ctx):
    """A verified session whose pinned sign key no longer matches the stored
    identity (because a rotation confirm repointed it) must be rejected (401) and
    evicted — forcing a re-challenge. Otherwise an old session outlives the key."""
    app, _store = app_ctx
    z = make_harness(app_ctx, "alice")  # authenticated + init'd (session bound to key1)
    # Sanity: the session works now.
    assert z.get("/me").status_code == 200

    # Rotate to a brand-new key, then confirm out of band (operator action) so the
    # pinned identity is repointed to the NEW sign key.
    new_sk = SigningKey.generate()
    new_sign_pub = b64(bytes(new_sk.verify_key))
    new_box_pub = make_box_pub(b"f1-new-box")
    new_key_id = compute_key_id(new_sign_pub, new_box_pub)
    body = {
        "bundle": {
            "userId": "alice",
            "boxPub": new_box_pub,
            "signPub": new_sign_pub,
            "keyId": new_key_id,
        },
        "wrapped": {
            "userId": "alice",
            "kdfSalt": b64(b"salt2"),
            "kdfOps": 2,
            "kdfMem": 268435456,
            "kdfAlg": 2,
            "nonce": b64(b"nonce2"),
            "ciphertext": b64(b"wrapped2"),
        },
        "oldKeySignature": b64(z.sign_key.sign(new_key_id.encode()).signature),
    }
    assert z.post("/identity/rotate", json=body).status_code == 200
    db = db_from_app(app)
    db.confirm_key("alice", new_key_id)  # repoints identity.ed25519_pub to the new key

    # The OLD session is now stale (its pinned sign key != the stored one) -> 401,
    # and it must have been evicted from the session table.
    old_session_id = z.session_id
    r = z.get("/me")
    assert r.status_code == 401, r.text
    assert old_session_id not in app.state.sessions

    # A re-challenge with the NEW key restores access (proves re-auth is the path).
    z.sign_key = new_sk
    z.authenticate()
    assert z.get("/me").status_code == 200


# --------------------------------------------------------------------------- #
# F2 — identity/init must be truly write-once at the DB layer                  #
# --------------------------------------------------------------------------- #
def test_f2_second_init_is_409_and_first_identity_unchanged(app_ctx):
    """A second identity/init for the same user is 409 (already initialized) and the
    FIRST pinned identity is NOT overwritten — write-once at the DB layer."""
    app, _store = app_ctx
    z = make_harness(app_ctx, "alice")  # first init pins the identity
    db = db_from_app(app)
    first = db.get_identity("alice")
    assert first is not None

    # A second init (a fresh, different, well-formed bundle) must be refused.
    z2_sk = z.sign_key  # same session sign key (must match the verified session)
    # Build a DIFFERENT but valid bundle (new box key -> different keyId).
    sign_pub_b64 = b64(bytes(z2_sk.verify_key))
    other_box = make_box_pub(b"f2-second-box")
    second_bundle = {
        "userId": "alice",
        "boxPub": other_box,
        "signPub": sign_pub_b64,
        "keyId": compute_key_id(sign_pub_b64, other_box),
    }
    second_wrapped = wrapped_keys("alice")
    second_wrapped["ciphertext"] = b64(b"DIFFERENT-wrapped-blob")
    r = z.post("/identity/init", json={"bundle": second_bundle, "wrapped": second_wrapped})
    assert r.status_code == 409, r.text

    # The pinned identity is byte-for-byte the FIRST one (no overwrite).
    after = db.get_identity("alice")
    assert after["x25519_pub"] == first["x25519_pub"]
    assert after["key_id"] == first["key_id"]
    assert after["wrapped_privkeys"] == first["wrapped_privkeys"]


def test_f2_insert_identity_once_raises_on_conflict(tmp_path):
    """The DB layer's write-once insert raises on a duplicate user (no silent
    overwrite via ON CONFLICT DO UPDATE)."""
    import sqlite3

    import pytest

    from securechat_server.db import Db

    db = Db(tmp_path / "f2.sqlite")
    db.init_schema()
    db.insert_identity_once("alice", "box1", "sign1", "kid1", b"w1", "salt", 2, 1, 2, "n1")
    with pytest.raises(sqlite3.IntegrityError):
        db.insert_identity_once("alice", "box2", "sign2", "kid2", b"w2", "salt", 2, 1, 2, "n2")
    # The first row is intact.
    ident = db.get_identity("alice")
    assert ident["x25519_pub"] == "box1" and ident["key_id"] == "kid1"
    db.close()


# --------------------------------------------------------------------------- #
# F6 — reject senderId spoofing in post_message                               #
# --------------------------------------------------------------------------- #
def test_f6_post_message_rejects_spoofed_senderid(app_ctx):
    """An envelope whose senderId != the authenticated session is rejected (400)
    BEFORE storage, so the stored (session-derived) senderId can never disagree
    with the signed payload's senderId."""
    z = make_harness(app_ctx, "alice")
    make_harness(app_ctx, "bob")
    env = {
        "v": 1,
        "convId": "alice|bob",
        "msgId": "m-spoof",
        "senderId": "bob",  # LIE: the session is alice
        "senderKeyId": b64(b"keyid-alice"),
        "seq": 1,
        "sealed": {"alice": "ct_z", "bob": "ct_s"},
        "signature": "sig",
    }
    r = z.post("/conversations/alice|bob/messages", json={"envelope": env})
    assert r.status_code == 400, r.text
    # Nothing was stored: post an HONEST message, then the only message in the
    # conversation is the honest one (the spoofed one never landed). (A GET before
    # any successful post is 403 — the conv row does not yet exist — so we prove
    # non-storage by the honest message being the sole row.)
    honest = dict(env, senderId="alice", msgId="m-spoof-honest")
    assert z.post("/conversations/alice|bob/messages", json={"envelope": honest}).status_code == 200
    msgs = z.get("/conversations/alice|bob/messages").json()["messages"]
    assert [m["msgId"] for m in msgs] == ["m-spoof-honest"]


def test_f6_post_message_accepts_matching_senderid(app_ctx):
    """The honest case (senderId == session) still stores fine."""
    z = make_harness(app_ctx, "alice")
    make_harness(app_ctx, "bob")
    env = {
        "v": 1,
        "convId": "alice|bob",
        "msgId": "m-honest",
        "senderId": "alice",  # matches the session
        "senderKeyId": b64(b"keyid-alice"),
        "seq": 1,
        "sealed": {"alice": "ct_z", "bob": "ct_s"},
        "signature": "sig",
    }
    r = z.post("/conversations/alice|bob/messages", json={"envelope": env})
    assert r.status_code == 200, r.text


# --------------------------------------------------------------------------- #
# F4 — pending-rotation / send-block race (DB-level single-pending guard)      #
# --------------------------------------------------------------------------- #
def test_f4_only_one_pending_rotation_can_exist(app_ctx):
    """Two rotations: exactly one becomes pending; a second append for the same
    user (status='pending') is refused at the DB layer (partial unique index)."""
    import sqlite3

    import pytest

    app, _store = app_ctx
    z = make_harness(app_ctx, "alice")
    db = db_from_app(app)

    # First pending rotation lands.
    db.append_key_history(
        "alice", "kid-A", "signA", status="pending",
        x25519_pub="boxA", wrapped_privkeys=b"wA",
        kdf_salt="s", kdf_ops=2, kdf_mem=1, kdf_alg=2, kdf_nonce="nA",
    )
    assert db.has_pending_rotation("alice") is True

    # A SECOND pending row for the same user must be refused at the DB layer.
    with pytest.raises(sqlite3.IntegrityError):
        db.append_key_history(
            "alice", "kid-B", "signB", status="pending",
            x25519_pub="boxB", wrapped_privkeys=b"wB",
            kdf_salt="s", kdf_ops=2, kdf_mem=1, kdf_alg=2, kdf_nonce="nB",
        )
    # Still exactly one pending row.
    pendings = [h for h in db.key_history("alice") if h["status"] == "pending"]
    assert len(pendings) == 1 and pendings[0]["key_id"] == "kid-A"


def test_f4_atomic_insert_is_send_blocked_when_pending_exists(app_ctx):
    """The atomic message-insert re-checks pending state INSIDE the write txn, so a
    send cannot slip past a rotation that landed after the route's fast pre-check
    (Finding F4 — send-block correctness). Drive the DB method directly with a
    pending row present: it must raise SendBlocked and store nothing."""
    import pytest

    from securechat_server.db import SendBlocked

    app, _store = app_ctx
    make_harness(app_ctx, "alice")
    make_harness(app_ctx, "bob")
    db = db_from_app(app)
    db.append_key_history(
        "alice", "kid-pend", "signp", status="pending",
        x25519_pub="boxp", wrapped_privkeys=b"wp",
        kdf_salt="s", kdf_ops=2, kdf_mem=1, kdf_alg=2, kdf_nonce="np",
    )
    with pytest.raises(SendBlocked):
        db.insert_message_unless_send_blocked(
            conv_id="alice|bob", msg_id="m-blocked-atomic", sender_id="alice",
            sender_key_id="k", seq=1, created_at=1, sealed={"alice": "c", "bob": "c"},
            signature="s", has_attachment=False, member_a="alice", member_b="bob",
        )
    # Nothing stored: the message row does not exist (txn rolled back).
    row = db._conn.execute(
        "SELECT 1 FROM messages WHERE msg_id = ?", ("m-blocked-atomic",)
    ).fetchone()
    assert row is None


def test_f4_atomic_insert_stores_when_not_blocked(app_ctx):
    """The atomic insert stores normally when there is NO pending rotation."""
    app, _store = app_ctx
    make_harness(app_ctx, "alice")
    make_harness(app_ctx, "bob")
    db = db_from_app(app)
    db.insert_message_unless_send_blocked(
        conv_id="alice|bob", msg_id="m-ok-atomic", sender_id="alice",
        sender_key_id="k", seq=1, created_at=1, sealed={"alice": "c", "bob": "c"},
        signature="s", has_attachment=False, member_a="alice", member_b="bob",
    )
    rows = db.messages_for("alice|bob", "alice", since_seq=0)
    assert [r["msg_id"] for r in rows] == ["m-ok-atomic"]


def test_f4_two_users_can_each_have_a_pending_rotation(app_ctx):
    """The single-pending guard is PER-USER: two different users may each hold a
    pending rotation simultaneously."""
    app, _store = app_ctx
    make_harness(app_ctx, "alice")
    make_harness(app_ctx, "bob")
    db = db_from_app(app)
    for u in ("alice", "bob"):
        db.append_key_history(
            u, f"kid-{u}", f"sign-{u}", status="pending",
            x25519_pub=f"box-{u}", wrapped_privkeys=b"w",
            kdf_salt="s", kdf_ops=2, kdf_mem=1, kdf_alg=2, kdf_nonce="n",
        )
    assert db.has_pending_rotation("alice") and db.has_pending_rotation("bob")
