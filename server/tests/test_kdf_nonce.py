# server/tests/test_kdf_nonce.py
"""Tests for the wrapped-secretbox `nonce` persistence (roaming-login fix).

CONFIRMED BUG (Task 2.5 left it): the browser wraps the user's private keys with
libsodium secretbox, producing a SEPARATE random `nonce` + `ciphertext`
(client/src/crypto/passphrase.ts:81-98). `unwrapPrivateKeys` REQUIRES `w.nonce`
to open the box (passphrase.ts:120). The server accepted `WrappedKeysIn.nonce`
(api.py) but never persisted it: neither `identity` nor `key_history` had a nonce
column, and `GET /identity/me/wrapped` never returned it. A user logging in from a
SECOND device fetched the wrapped blob with NO nonce and could not unwrap →
roaming login was broken.

The nonce is NOT secret (secretbox nonces are public). The server stores it
OPAQUELY as the client's base64url string and passes it through verbatim — it is
never base64-decoded and never touches the wire_b64 helper, exactly like the
public-key bundle fields. These tests assert that opaque pass-through round-trips
on every path: init, rotate→confirm, and a legacy-DB migration.
"""

from __future__ import annotations

import sqlite3

import pytest
from nacl.signing import SigningKey

from securechat_server.db import Db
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
# DB layer: the nonce is stored on `identity` and returned by get_identity.    #
# --------------------------------------------------------------------------- #
def test_upsert_identity_stores_and_returns_kdf_nonce(tmp_path):
    db = Db(tmp_path / "n.sqlite")
    db.init_schema()
    db.upsert_identity(
        "alice", "boxpub", "signpub", "kid1", b"wrapped", "salt", 2, 268435456, 2,
        kdf_nonce="the-opaque-nonce",
    )
    ident = db.get_identity("alice")
    assert ident is not None
    # Stored verbatim as an opaque string — never decoded.
    assert ident["kdf_nonce"] == "the-opaque-nonce"


# --------------------------------------------------------------------------- #
# DB layer: a confirmed rotation promotes the NEW nonce into `identity`.        #
# --------------------------------------------------------------------------- #
def test_confirm_promotes_new_kdf_nonce(tmp_path):
    db = Db(tmp_path / "n.sqlite")
    db.init_schema()
    sk1 = SigningKey.generate()
    sk2 = SigningKey.generate()
    pub1 = b64(bytes(sk1.verify_key))
    pub2 = b64(bytes(sk2.verify_key))
    db.upsert_identity(
        "alice", b64(b"old-box"), pub1, "kid-1", b"old-wrapped",
        "old-salt", 2, 268435456, 2, kdf_nonce="old-nonce",
    )
    db.append_key_history("alice", "kid-1", pub1, status="active")

    # Rotation lands as pending, carrying the FULL new bundle incl. the new nonce.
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
    # While pending, the pinned identity nonce is UNCHANGED (no premature swap).
    assert db.get_identity("alice")["kdf_nonce"] == "old-nonce"

    db.confirm_key("alice", "kid-2")
    # After confirm, the pinned identity carries the NEW nonce.
    assert db.get_identity("alice")["kdf_nonce"] == "new-nonce"


# --------------------------------------------------------------------------- #
# Legacy DB migration: a pre-existing DB without kdf_nonce is ALTERed in.       #
# --------------------------------------------------------------------------- #
def test_init_schema_migrates_legacy_identity_without_kdf_nonce(tmp_path):
    """A DB created by an EARLIER build has `identity`/`key_history` WITHOUT a
    kdf_nonce column. CREATE TABLE IF NOT EXISTS won't add it, so init_schema must
    ALTER it in (idempotently) — otherwise the insert/select paths break."""
    path = tmp_path / "legacy.sqlite"
    conn = sqlite3.connect(path)
    conn.executescript(
        """
        CREATE TABLE users (
            user_id TEXT PRIMARY KEY, tailnet_login TEXT, display_name TEXT,
            created_at INTEGER NOT NULL
        );
        CREATE TABLE identity (
            user_id TEXT PRIMARY KEY REFERENCES users(user_id),
            x25519_pub TEXT NOT NULL, ed25519_pub TEXT NOT NULL, key_id TEXT NOT NULL,
            wrapped_privkeys BLOB NOT NULL, kdf_salt TEXT NOT NULL,
            kdf_ops INTEGER NOT NULL, kdf_mem INTEGER NOT NULL, kdf_alg INTEGER NOT NULL,
            updated_at INTEGER NOT NULL
        );
        CREATE TABLE key_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id TEXT NOT NULL REFERENCES users(user_id),
            key_id TEXT NOT NULL, ed25519_pub TEXT NOT NULL, status TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            x25519_pub TEXT, wrapped_privkeys BLOB, kdf_salt TEXT,
            kdf_ops INTEGER, kdf_mem INTEGER, kdf_alg INTEGER
        );
        """
    )
    conn.commit()
    conn.close()

    db = Db(path)
    db.init_schema()  # must add the missing kdf_nonce column, idempotently
    icols = {r[1] for r in db._conn.execute("PRAGMA table_info(identity)").fetchall()}
    kcols = {r[1] for r in db._conn.execute("PRAGMA table_info(key_history)").fetchall()}
    assert "kdf_nonce" in icols
    assert "kdf_nonce" in kcols

    # And the new insert/select path works against the migrated table.
    db.upsert_identity(
        "alice", "b", "s", "k", b"w", "salt", 2, 268435456, 2, kdf_nonce="n-after",
    )
    assert db.get_identity("alice")["kdf_nonce"] == "n-after"
    # Idempotent: a second init_schema must not error.
    db.init_schema()
    db.close()


# --------------------------------------------------------------------------- #
# Legacy DB with an EXISTING pending rotation (no kdf_nonce) is recoverable.    #
# --------------------------------------------------------------------------- #
def test_migration_cancels_legacy_pending_without_nonce(tmp_path):
    """Security migration invariant: a rotation already PENDING before this upgrade has a
    NULL kdf_nonce. Confirming it would try to write NULL into identity.kdf_nonce
    (NOT NULL) -> IntegrityError, permanently send-blocking the account. The
    migration must CANCEL such legacy pending rows so the account is recoverable
    (a fresh rotation, which now carries a nonce, can be submitted)."""
    path = tmp_path / "legacy_pending.sqlite"
    conn = sqlite3.connect(path)
    conn.executescript(
        """
        CREATE TABLE users (
            user_id TEXT PRIMARY KEY, tailnet_login TEXT, display_name TEXT,
            created_at INTEGER NOT NULL
        );
        CREATE TABLE identity (
            user_id TEXT PRIMARY KEY REFERENCES users(user_id),
            x25519_pub TEXT NOT NULL, ed25519_pub TEXT NOT NULL, key_id TEXT NOT NULL,
            wrapped_privkeys BLOB NOT NULL, kdf_salt TEXT NOT NULL,
            kdf_ops INTEGER NOT NULL, kdf_mem INTEGER NOT NULL, kdf_alg INTEGER NOT NULL,
            updated_at INTEGER NOT NULL
        );
        CREATE TABLE key_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id TEXT NOT NULL REFERENCES users(user_id),
            key_id TEXT NOT NULL, ed25519_pub TEXT NOT NULL, status TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            x25519_pub TEXT, wrapped_privkeys BLOB, kdf_salt TEXT,
            kdf_ops INTEGER, kdf_mem INTEGER, kdf_alg INTEGER
        );
        INSERT INTO users (user_id, created_at) VALUES ('alice', 1);
        INSERT INTO identity (
            user_id, x25519_pub, ed25519_pub, key_id, wrapped_privkeys,
            kdf_salt, kdf_ops, kdf_mem, kdf_alg, updated_at
        ) VALUES ('alice', 'oldbox', 'oldsign', 'kid-1', x'00', 'salt', 2, 1, 2, 1);
        INSERT INTO key_history (
            user_id, key_id, ed25519_pub, status, created_at,
            x25519_pub, wrapped_privkeys, kdf_salt, kdf_ops, kdf_mem, kdf_alg
        ) VALUES ('alice', 'kid-1', 'oldsign', 'active', 1, NULL, NULL, NULL, NULL, NULL, NULL);
        INSERT INTO key_history (
            user_id, key_id, ed25519_pub, status, created_at,
            x25519_pub, wrapped_privkeys, kdf_salt, kdf_ops, kdf_mem, kdf_alg
        ) VALUES ('alice', 'kid-2', 'newsign', 'pending', 2, 'newbox', x'01', 's2', 3, 4, 2);
        """
    )
    conn.commit()
    conn.close()

    db = Db(path)
    db.init_schema()  # migration must cancel the legacy nonce-less pending row
    statuses = {h["key_id"]: h["status"] for h in db.key_history("alice")}
    assert statuses["kid-2"] == "cancelled"
    # Account is recoverable: no longer send-blocked, and confirming the old
    # nonce-less pending key now raises a clean KeyError (it is no longer pending)
    # rather than crashing on the NOT NULL constraint.
    assert db.is_send_blocked("alice") is False
    with pytest.raises(KeyError):
        db.confirm_key("alice", "kid-2")
    # A fresh rotation (carrying a nonce) can be confirmed cleanly.
    db.append_key_history(
        "alice", "kid-3", "newsign3", status="pending",
        x25519_pub="box3", wrapped_privkeys=b"w3",
        kdf_salt="s3", kdf_ops=2, kdf_mem=1, kdf_alg=2, kdf_nonce="fresh-nonce",
    )
    db.confirm_key("alice", "kid-3")
    assert db.get_identity("alice")["kdf_nonce"] == "fresh-nonce"
    db.close()


def test_migration_self_heals_existing_nonce_column_with_stuck_pending(tmp_path):
    """Security migration invariant: the cancel step must self-heal a DB that ALREADY has
    the kdf_nonce column but still carries a nonce-less pending row (reachable after
    an interim add-column-only build or an interrupted migration). The cancel runs
    UNCONDITIONALLY (not only in the ADD-COLUMN branch), so init_schema() recovers
    that residual state too."""
    path = tmp_path / "residual.sqlite"
    conn = sqlite3.connect(path)
    # Schema ALREADY has kdf_nonce on both tables (post add-column), but a pending
    # row was left with a NULL nonce by the interim build.
    conn.executescript(
        """
        CREATE TABLE users (
            user_id TEXT PRIMARY KEY, tailnet_login TEXT, display_name TEXT,
            created_at INTEGER NOT NULL
        );
        CREATE TABLE identity (
            user_id TEXT PRIMARY KEY REFERENCES users(user_id),
            x25519_pub TEXT NOT NULL, ed25519_pub TEXT NOT NULL, key_id TEXT NOT NULL,
            wrapped_privkeys BLOB NOT NULL, kdf_salt TEXT NOT NULL,
            kdf_ops INTEGER NOT NULL, kdf_mem INTEGER NOT NULL, kdf_alg INTEGER NOT NULL,
            kdf_nonce TEXT NOT NULL DEFAULT '', updated_at INTEGER NOT NULL
        );
        CREATE TABLE key_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id TEXT NOT NULL REFERENCES users(user_id),
            key_id TEXT NOT NULL, ed25519_pub TEXT NOT NULL, status TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            x25519_pub TEXT, wrapped_privkeys BLOB, kdf_salt TEXT,
            kdf_ops INTEGER, kdf_mem INTEGER, kdf_alg INTEGER, kdf_nonce TEXT
        );
        INSERT INTO users (user_id, created_at) VALUES ('alice', 1);
        INSERT INTO identity (
            user_id, x25519_pub, ed25519_pub, key_id, wrapped_privkeys,
            kdf_salt, kdf_ops, kdf_mem, kdf_alg, kdf_nonce, updated_at
        ) VALUES ('alice', 'oldbox', 'oldsign', 'kid-1', x'00', 'salt', 2, 1, 2, '', 1);
        INSERT INTO key_history (
            user_id, key_id, ed25519_pub, status, created_at,
            x25519_pub, wrapped_privkeys, kdf_salt, kdf_ops, kdf_mem, kdf_alg, kdf_nonce
        ) VALUES ('alice', 'kid-1', 'oldsign', 'active', 1, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
        INSERT INTO key_history (
            user_id, key_id, ed25519_pub, status, created_at,
            x25519_pub, wrapped_privkeys, kdf_salt, kdf_ops, kdf_mem, kdf_alg, kdf_nonce
        ) VALUES ('alice', 'kid-2', 'newsign', 'pending', 2, 'newbox', x'01', 's2', 3, 4, 2, NULL);
        """
    )
    conn.commit()
    conn.close()

    db = Db(path)
    db.init_schema()  # cancel runs even though the column already exists
    statuses = {h["key_id"]: h["status"] for h in db.key_history("alice")}
    assert statuses["kid-2"] == "cancelled"
    assert db.is_send_blocked("alice") is False
    db.close()


# --------------------------------------------------------------------------- #
# API end-to-end: init -> GET /identity/me/wrapped returns the SAME nonce.      #
# --------------------------------------------------------------------------- #
def test_init_wrapped_roundtrips_nonce(app_ctx):
    """The exact bug: a second device must be able to unwrap. The nonce uploaded
    at /identity/init must come back byte-for-byte from GET /identity/me/wrapped
    (the client needs `w.nonce` to call crypto_secretbox_open_easy)."""
    z = make_harness(app_ctx, "alice", init=False)
    wrapped = wrapped_keys("alice")
    wrapped["nonce"] = b64(b"roaming-nonce-alice")  # base64url, like the browser
    r = z.post(
        "/identity/init",
        json={"bundle": public_bundle(z.sign_key, "alice"), "wrapped": wrapped},
    )
    assert r.status_code == 200, r.text

    got = z.get("/identity/me/wrapped")
    assert got.status_code == 200, got.text
    body = got.json()
    # The wire field is `nonce` (matches WrappedKeys in client/src/crypto/types.ts).
    assert body["nonce"] == b64(b"roaming-nonce-alice")
    # And it round-trips the full wrapped blob (ciphertext + nonce together).
    assert body["ciphertext"] == wrapped["ciphertext"]


# --------------------------------------------------------------------------- #
# API end-to-end: rotate -> confirm -> GET returns the NEW nonce.              #
# --------------------------------------------------------------------------- #
def test_rotation_confirm_updates_wrapped_nonce(app_ctx):
    """After a confirmed rotation, /identity/me/wrapped must return the NEW nonce
    (paired with the new ciphertext) — otherwise post-rotation roaming login pulls
    a nonce that no longer matches the wrapped blob and unwrap fails."""
    app, _store = app_ctx
    z = make_harness(app_ctx, "alice")  # init pins alice's first key + nonce

    new_sk = SigningKey.generate()
    new_sign_pub = b64(bytes(new_sk.verify_key))
    new_box_pub = make_box_pub(b"new-box")
    # keyId is now bound to the keys (Finding 3): compute it like the client.
    new_key_id = compute_key_id(new_sign_pub, new_box_pub)
    new_nonce = b64(b"rotated-nonce")
    new_ct = b64(b"rotated-wrapped")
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
            "nonce": new_nonce,
            "ciphertext": new_ct,
        },
        "oldKeySignature": b64(z.sign_key.sign(new_key_id.encode()).signature),
    }
    assert z.post("/identity/rotate", json=body).status_code == 200

    # Confirm out of band on the SAME wired DB (no HTTP route — operator action).
    db_from_app(app).confirm_key("alice", new_key_id)

    # Finding F1: confirming the rotation evicts the OLD session (its pinned key no
    # longer matches the stored identity). Re-authenticate with the NEW key, then
    # the roaming login pulls the NEW nonce + ciphertext.
    assert z.get("/identity/me/wrapped").status_code == 401
    z.sign_key = new_sk
    z.authenticate()
    wrapped = z.get("/identity/me/wrapped").json()
    assert wrapped["nonce"] == new_nonce
    assert wrapped["ciphertext"] == new_ct
