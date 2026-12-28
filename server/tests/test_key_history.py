# server/tests/test_key_history.py
"""Tests for key history + safe rotation (Task 2.5b, amendment B9 / spec C3, H4).

C3/H4 require an append-only key history and a SAFE rotation path so a malicious
server cannot silently swap a contact's public key:

  * `POST /identity/init` pins the first key (one-time — Task 2.5). Every accepted
    key (initial + each rotation) lands in an APPEND-ONLY `key_history` table.
  * A rotation MUST be signed by the user's OLD (currently-pinned) Ed25519 key —
    an unsigned or wrong-key rotation is refused (spec H4). This proves the
    rotation came from someone holding the previous identity, not a server swap.
  * An accepted rotation enters a PENDING-REVERIFY state and BLOCKS the account's
    sends until the owner confirms the new key out of band. While pending, the
    client raises a loud "identity changed — re-verify" warning (client Task 3.3).
  * Out-of-band confirmation clears the pending state and unblocks sends.

The first tests exercise the db.key_history layer directly (append-only,
ordering, pending/confirm lifecycle); the API tests drive the authenticated,
origin-guarded rotation route via the shared `conftest` Harness.
"""

from __future__ import annotations

import base64

import pytest
from nacl.signing import SigningKey

from securechat_server.db import Db
from _securechat_testkit import (  # type: ignore[import-not-found]
    b64,
    compute_key_id,
    db_from_app,
    make_box_pub,
    make_harness,
)

# `app_ctx` is auto-discovered as a fixture from conftest.


def _keypair():
    sk = SigningKey.generate()
    return sk, b64(bytes(sk.verify_key))


def _seed_identity(db: Db, user: str, sign_pub_b64: str, key_id: str):
    db.upsert_identity(
        user, b64(b"box"), sign_pub_b64, key_id, b"wrapped", "salt", 2, 268435456, 2,
        kdf_nonce="nonce-" + key_id,
    )


# --------------------------------------------------------------------------- #
# Append-only key_history table                                               #
# --------------------------------------------------------------------------- #
def test_init_pins_first_key_into_history(tmp_path):
    db = Db(tmp_path / "k.sqlite")
    db.init_schema()
    _, pub = _keypair()
    _seed_identity(db, "alice", pub, "kid-1")
    db.append_key_history("alice", "kid-1", pub, status="active")

    hist = db.key_history("alice")
    assert len(hist) == 1
    assert hist[0]["key_id"] == "kid-1"
    assert hist[0]["ed25519_pub"] == pub
    assert hist[0]["status"] == "active"


def _append_pending(db: Db, user: str, key_id: str, sign_pub: str):
    """Append a pending rotation carrying the full new bundle (Finding 1: a
    pending row must hold the box key + wrapped blob + kdf params + nonce)."""
    db.append_key_history(
        user, key_id, sign_pub, status="pending",
        x25519_pub=b64(b"box-" + key_id.encode()),
        wrapped_privkeys=b"wrapped-" + key_id.encode(),
        kdf_salt="salt-" + key_id,
        kdf_ops=2,
        kdf_mem=268435456,
        kdf_alg=2,
        kdf_nonce="nonce-" + key_id,
    )


def test_key_history_is_append_only_and_ordered(tmp_path):
    db = Db(tmp_path / "k.sqlite")
    db.init_schema()
    _, pub1 = _keypair()
    _, pub2 = _keypair()
    _seed_identity(db, "alice", pub1, "kid-1")
    db.append_key_history("alice", "kid-1", pub1, status="active")
    _append_pending(db, "alice", "kid-2", pub2)

    hist = db.key_history("alice")
    assert [h["key_id"] for h in hist] == ["kid-1", "kid-2"]
    # Append-only: the original row's content is unchanged.
    assert hist[0]["ed25519_pub"] == pub1
    assert hist[1]["status"] == "pending"
    # The pending row carries the full new bundle (box key + wrapped blob).
    assert hist[1]["x25519_pub"] == b64(b"box-kid-2")
    assert hist[1]["wrapped_privkeys"] == b"wrapped-kid-2"


def test_pending_rotation_requires_full_bundle(tmp_path):
    """A pending row that drops the box key / wrapped blob is the Finding-1 bug —
    the db layer must refuse it rather than persist a partial bundle."""
    db = Db(tmp_path / "k.sqlite")
    db.init_schema()
    _, pub1 = _keypair()
    _, pub2 = _keypair()
    _seed_identity(db, "alice", pub1, "kid-1")
    db.append_key_history("alice", "kid-1", pub1, status="active")
    with pytest.raises(ValueError):
        db.append_key_history("alice", "kid-2", pub2, status="pending")


def test_current_key_id_tracks_pinned_identity(tmp_path):
    db = Db(tmp_path / "k.sqlite")
    db.init_schema()
    _, pub = _keypair()
    _seed_identity(db, "carol", pub, "kid-A")
    assert db.current_key_id("carol") == "kid-A"
    assert db.current_key_id("nobody") is None


# --------------------------------------------------------------------------- #
# Pending-reverify lifecycle                                                  #
# --------------------------------------------------------------------------- #
def test_pending_reverify_blocks_then_confirm_unblocks(tmp_path):
    db = Db(tmp_path / "k.sqlite")
    db.init_schema()
    _, pub1 = _keypair()
    _, pub2 = _keypair()
    _seed_identity(db, "alice", pub1, "kid-1")
    db.append_key_history("alice", "kid-1", pub1, status="active")
    assert db.is_send_blocked("alice") is False

    # A rotation lands as pending -> sends are blocked until confirmed.
    _append_pending(db, "alice", "kid-2", pub2)
    assert db.is_send_blocked("alice") is True

    # Out-of-band confirmation clears the pending state.
    db.confirm_key("alice", "kid-2")
    assert db.is_send_blocked("alice") is False
    # The newly confirmed key is now the active/current one.
    assert db.current_key_id("alice") == "kid-2"


def test_confirm_unknown_pending_key_is_rejected(tmp_path):
    db = Db(tmp_path / "k.sqlite")
    db.init_schema()
    _, pub1 = _keypair()
    _seed_identity(db, "alice", pub1, "kid-1")
    db.append_key_history("alice", "kid-1", pub1, status="active")
    with pytest.raises(Exception):
        db.confirm_key("alice", "kid-does-not-exist")


# --------------------------------------------------------------------------- #
# Finding 1: confirm must promote the FULL new bundle (box key + wrapped blob) #
# --------------------------------------------------------------------------- #
def test_confirm_promotes_box_key_and_wrapped_blob(tmp_path):
    """A confirmed rotation must repoint the pinned identity's x25519 box key AND
    the wrapped private blob (+ kdf params) to the NEW bundle, not just the sign
    key. Otherwise peers seal to a stale box key and roaming login pulls a wrapped
    blob that no longer matches (Finding 1)."""
    db = Db(tmp_path / "k.sqlite")
    db.init_schema()
    _, pub1 = _keypair()
    _, pub2 = _keypair()
    # Pin the initial key with distinguishable old material.
    db.upsert_identity(
        "alice", b64(b"old-box"), pub1, "kid-1", b"old-wrapped",
        "old-salt", 2, 268435456, 2, kdf_nonce="old-nonce",
    )
    db.append_key_history("alice", "kid-1", pub1, status="active")

    # Rotation lands as pending, carrying the FULL new bundle.
    db.append_key_history(
        "alice", "kid-2", pub2, status="pending",
        x25519_pub=b64(b"new-box"),
        wrapped_privkeys=b"new-wrapped",
        kdf_salt="new-salt",
        kdf_ops=3,
        kdf_mem=536870912,
        kdf_alg=2,
        kdf_nonce="new-nonce",
    )
    # While pending, the pinned identity is UNCHANGED (no premature swap).
    pending = db.get_identity("alice")
    assert pending["x25519_pub"] == b64(b"old-box")
    assert pending["wrapped_privkeys"] == b"old-wrapped"
    assert pending["ed25519_pub"] == pub1
    assert pending["kdf_nonce"] == "old-nonce"

    db.confirm_key("alice", "kid-2")

    ident = db.get_identity("alice")
    # ALL of key_id, sign key, box key, wrapped blob, kdf params, and the secretbox
    # nonce are promoted (the nonce is needed for post-rotation roaming unlock).
    assert ident["key_id"] == "kid-2"
    assert ident["ed25519_pub"] == pub2
    assert ident["x25519_pub"] == b64(b"new-box")
    assert ident["wrapped_privkeys"] == b"new-wrapped"
    assert ident["kdf_salt"] == "new-salt"
    assert ident["kdf_ops"] == 3
    assert ident["kdf_mem"] == 536870912
    assert ident["kdf_alg"] == 2
    assert ident["kdf_nonce"] == "new-nonce"


# --------------------------------------------------------------------------- #
# Finding 2: a second pending rotation must not permanently lock sends          #
# --------------------------------------------------------------------------- #
def test_confirm_clears_all_other_pending_rows(tmp_path):
    """`confirm_key` is defense-in-depth: even if two rotations SOMEHOW both reached
    'pending' (e.g. a legacy DB that predates the Finding F4 partial unique index),
    confirming one must resolve EVERY other pending row so the account is not left
    permanently send-blocked.

    Finding F4 now makes two pending rows IMPOSSIBLE to create through the normal
    path (the partial unique index rejects the second). To still exercise the
    confirm cleanup, we DROP that index to simulate the legacy two-pending state,
    insert the second pending row, then confirm and assert it cleans up. The
    `confirm_key` cancel-others logic stays in the code as the belt to the index's
    suspenders."""
    db = Db(tmp_path / "k.sqlite")
    db.init_schema()
    _, pub1 = _keypair()
    _, pub2 = _keypair()
    _, pub3 = _keypair()
    db.upsert_identity(
        "alice", b64(b"box1"), pub1, "kid-1", b"w1", "s1", 2, 268435456, 2,
        kdf_nonce="n1",
    )
    db.append_key_history("alice", "kid-1", pub1, status="active")
    db.append_key_history(
        "alice", "kid-2", pub2, status="pending",
        x25519_pub=b64(b"box2"), wrapped_privkeys=b"w2",
        kdf_salt="s2", kdf_ops=2, kdf_mem=268435456, kdf_alg=2, kdf_nonce="n2",
    )
    # Simulate a legacy DB (pre-F4 index): drop the guard so a SECOND pending row
    # can exist, then re-create it afterwards (state we are explicitly healing).
    db._conn.execute("DROP INDEX IF EXISTS ux_key_history_one_pending_per_user")
    db.append_key_history(
        "alice", "kid-3", pub3, status="pending",
        x25519_pub=b64(b"box3"), wrapped_privkeys=b"w3",
        kdf_salt="s3", kdf_ops=2, kdf_mem=268435456, kdf_alg=2, kdf_nonce="n3",
    )
    assert db.is_send_blocked("alice") is True

    db.confirm_key("alice", "kid-2")

    # Confirming kid-2 must leave NO row in 'pending' — sends are unblocked.
    assert db.is_send_blocked("alice") is False
    assert db.current_key_id("alice") == "kid-2"
    statuses = {h["key_id"]: h["status"] for h in db.key_history("alice")}
    assert statuses["kid-2"] == "active"
    assert statuses["kid-3"] != "pending"


# --------------------------------------------------------------------------- #
# Rotation must be signed by the OLD key (spec H4) — via the API                #
# --------------------------------------------------------------------------- #
def _rotation_body(old_sign_key: SigningKey, new_user: str, new_sk: SigningKey | None = None):
    """Build a rotation request: a brand-new key, signed by the OLD pinned key.

    `new_sk` is injectable so a test that must RE-AUTHENTICATE after confirming the
    rotation (Finding F1 evicts the old session once the pinned key changes) can
    hold the new signing key and run a fresh challenge handshake with it."""
    new_sk = new_sk or SigningKey.generate()
    new_pub = b64(bytes(new_sk.verify_key))
    new_box = make_box_pub(b"new-box-" + new_user.encode())
    # keyId is now bound to the keys (Finding 3): compute it like the client.
    new_key_id = compute_key_id(new_pub, new_box)
    new_bundle = {
        "userId": new_user,
        "boxPub": new_box,
        "signPub": new_pub,
        "keyId": new_key_id,
    }
    new_wrapped = {
        "userId": new_user,
        "kdfSalt": b64(b"salt2"),
        "kdfOps": 2,
        "kdfMem": 268435456,
        "kdfAlg": 2,
        "nonce": b64(b"nonce2"),
        "ciphertext": b64(b"wrapped2"),
    }
    # The rotation is authorized by signing the NEW keyId bytes with the OLD key.
    old_sig = b64(old_sign_key.sign(new_key_id.encode()).signature)
    return {
        "bundle": new_bundle,
        "wrapped": new_wrapped,
        "oldKeySignature": old_sig,
    }


def test_rotation_signed_by_old_key_is_accepted_and_pending(app_ctx):
    z = make_harness(app_ctx, "alice")  # init pins alice's first key
    body = _rotation_body(z.sign_key, "alice")
    r = z.post("/identity/rotate", json=body)
    assert r.status_code == 200, r.text
    # After a valid rotation the account is in pending-reverify -> sends blocked.
    me = z.get("/me").json()
    assert me["keyChangePending"] is True


def test_rotation_without_old_key_signature_is_rejected(app_ctx):
    z = make_harness(app_ctx, "alice")
    body = _rotation_body(z.sign_key, "alice")
    body.pop("oldKeySignature")
    r = z.post("/identity/rotate", json=body)
    assert r.status_code == 422  # missing required field


def test_rotation_signed_by_wrong_key_is_rejected(app_ctx):
    z = make_harness(app_ctx, "alice")
    wrong_key = SigningKey.generate()  # NOT the pinned old key
    body = _rotation_body(wrong_key, "alice")
    r = z.post("/identity/rotate", json=body)
    assert r.status_code == 403


def test_pending_rotation_blocks_sends_until_confirmed(app_ctx):
    # alice rotates (pending). A send is blocked until the owner confirms.
    make_harness(app_ctx, "bob")
    z = make_harness(app_ctx, "alice")
    body = _rotation_body(z.sign_key, "alice")
    assert z.post("/identity/rotate", json=body).status_code == 200

    env = {
        "v": 1,
        "convId": "alice|bob",
        "msgId": "m-blocked",
        "senderId": "alice",
        "senderKeyId": b64(b"keyid-alice"),
        "seq": 1,
        "sealed": {"alice": "ct_z", "bob": "ct_s"},
        "signature": "sig",
    }
    r = z.post("/conversations/alice|bob/messages", json={"envelope": env})
    assert r.status_code == 409  # blocked: identity changed, pending re-verify
    assert "ct_" not in r.text


# --------------------------------------------------------------------------- #
# Finding 2 (API): a second rotation while one is pending must be rejected      #
# --------------------------------------------------------------------------- #
def test_double_rotate_while_pending_is_rejected(app_ctx):
    """A second POST /identity/rotate while a rotation is already pending must be
    refused (409). Two pending rows could otherwise permanently send-block the
    account, since confirm promotes only one key (Finding 2)."""
    z = make_harness(app_ctx, "alice")
    first = _rotation_body(z.sign_key, "alice")
    assert z.post("/identity/rotate", json=first).status_code == 200

    # The old key still validates, but a second rotation must be blocked while
    # the first is still pending re-verify.
    second = _rotation_body(z.sign_key, "alice")
    r = z.post("/identity/rotate", json=second)
    assert r.status_code == 409, r.text
    # Still exactly one pending rotation -> still send-blocked, recoverable.
    assert z.get("/me").json()["keyChangePending"] is True


# --------------------------------------------------------------------------- #
# Finding 1 (API end-to-end): a confirmed rotation updates the box key + wrapped #
# --------------------------------------------------------------------------- #
def test_confirmed_rotation_updates_contacts_box_key_and_wrapped(app_ctx):
    """After a confirmed rotation, peers fetched via /contacts must see the NEW
    boxPub and /identity/me/wrapped must return the NEW wrapped blob — otherwise
    encryption-to-user and roaming login break (Finding 1, end to end)."""
    app, store = app_ctx
    # Reach into the wired DB through the app so we can confirm out of band
    # (the out-of-band confirm has no HTTP route — it is operator action).
    z = make_harness(app_ctx, "alice")
    bob = make_harness(app_ctx, "bob")

    new_sk = SigningKey.generate()  # hold the new key so we can re-auth after confirm
    body = _rotation_body(z.sign_key, "alice", new_sk=new_sk)
    new_box = body["bundle"]["boxPub"]
    new_kid = body["bundle"]["keyId"]
    new_ct = body["wrapped"]["ciphertext"]
    assert z.post("/identity/rotate", json=body).status_code == 200

    # Confirm the rotation out of band on the same DB the app is wired to.
    db = db_from_app(app)
    db.confirm_key("alice", new_kid)

    # bob (alice's contact) now sees alice's NEW box key + keyId.
    contacts = bob.get("/contacts").json()["contacts"]
    alice_bundle = next(c for c in contacts if c["userId"] == "alice")
    assert alice_bundle["boxPub"] == new_box
    assert alice_bundle["keyId"] == new_kid

    # Finding F1: confirming the rotation repointed alice's pinned key, so the OLD
    # session is now evicted. alice must RE-AUTHENTICATE with the new key, then the
    # roaming login pulls the NEW wrapped blob (matches the new key).
    assert z.get("/identity/me/wrapped").status_code == 401  # old session is dead
    z.sign_key = new_sk
    z.authenticate()
    wrapped = z.get("/identity/me/wrapped").json()
    assert wrapped["ciphertext"] == new_ct
