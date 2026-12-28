import sqlite3

import pytest

from securechat_server.db import Db, NotAMember


def _seed(tmp_path):
    db = Db(tmp_path / "t.sqlite")
    db.init_schema()
    db.upsert_identity("alice", "boxpub", "signpub", "kid1", b"wrapped", "salt", 2, 268435456, 2, "nonce1")
    db.upsert_identity("carol", "boxpub2", "signpub2", "kid2", b"wrapped2", "salt2", 2, 268435456, 2, "nonce2")
    db.create_conversation("alice|carol", "alice", "carol")
    db.insert_message("alice|carol", "m1", "alice", "kid1", 1, 1000, {"alice": "ct_a", "carol": "ct_b"}, "sig", False)
    return db


def test_message_insert_is_ciphertext_only(tmp_path):
    db = _seed(tmp_path)
    rows = db.messages_for("alice|carol", "carol", since_seq=0)
    assert rows[0]["msg_id"] == "m1"
    # the DB stores ONLY ciphertext fields — no plaintext column exists
    assert set(rows[0].keys()) >= {"msg_id", "seq", "sealed", "signature"}
    assert "body" not in rows[0] and "plaintext" not in rows[0]


def test_init_schema_migrates_legacy_messages_table(tmp_path):
    # Finding 1 (migration): a DB created by an EARLIER build has a `messages`
    # table WITHOUT sender_key_id. CREATE TABLE IF NOT EXISTS won't add the
    # column, so init_schema must ALTER it in — otherwise every insert/select
    # breaks on an existing DB. Build the legacy table by hand, then migrate.
    path = tmp_path / "legacy.sqlite"
    conn = sqlite3.connect(path)
    conn.executescript(
        """
        CREATE TABLE conversations (
            conv_id TEXT PRIMARY KEY, member_a TEXT NOT NULL, member_b TEXT NOT NULL
        );
        CREATE TABLE messages (
            msg_id TEXT PRIMARY KEY,
            conv_id TEXT NOT NULL,
            sender_id TEXT NOT NULL,
            seq INTEGER NOT NULL,
            created_at INTEGER NOT NULL,
            sealed TEXT NOT NULL,
            signature TEXT NOT NULL,
            has_attachment INTEGER NOT NULL DEFAULT 0,
            UNIQUE(conv_id, seq)
        );
        """
    )
    conn.commit()
    conn.close()

    db = Db(path)
    db.init_schema()  # must add the missing column, idempotently
    cols = {r[1] for r in db._conn.execute("PRAGMA table_info(messages)").fetchall()}
    assert "sender_key_id" in cols
    # And the new insert path works against the migrated table.
    db.upsert_identity("alice", "b", "s", "k", b"w", "salt", 2, 268435456, 2, "n")
    db.upsert_identity("carol", "b2", "s2", "k2", b"w2", "salt2", 2, 268435456, 2, "n2")
    db.create_conversation("alice|carol", "alice", "carol")
    db.insert_message("alice|carol", "m1", "alice", "kid1", 1, 1000, {"alice": "c", "carol": "c"}, "sig", False)
    rows = db.messages_for("alice|carol", "carol", since_seq=0)
    assert rows[0]["sender_key_id"] == "kid1"
    # Idempotent: a second init_schema must not error.
    db.init_schema()
    db.close()


def test_message_round_trips_sender_key_id(tmp_path):
    # Finding 1 (CRITICAL): the data layer must store and return sender_key_id so
    # a recipient can pick the right pinned bundle to verify the signature.
    db = _seed(tmp_path)
    rows = db.messages_for("alice|carol", "carol", since_seq=0)
    assert rows[0]["sender_key_id"] == "kid1"


def test_non_member_is_rejected_before_reading_any_row(tmp_path):
    # The single most security-relevant behavior: a non-member must be refused
    # (not silently handed an empty list) so the API maps it to 403.
    db = _seed(tmp_path)
    with pytest.raises(NotAMember):
        db.messages_for("alice|carol", "stranger", since_seq=0)
    # NotAMember must also fire for an unknown conversation (no membership leak).
    with pytest.raises(NotAMember):
        db.messages_for("alice|nobody", "alice", since_seq=0)
    assert issubclass(NotAMember, PermissionError)


def test_since_seq_filters_already_seen_messages(tmp_path):
    db = _seed(tmp_path)
    db.insert_message("alice|carol", "m2", "carol", "kid2", 2, 2000, {"alice": "c2a", "carol": "c2b"}, "sig2", False)
    # since_seq=1 returns only seq > 1 (exercises the seq filter the first test skipped).
    rows = db.messages_for("alice|carol", "alice", since_seq=1)
    assert [r["msg_id"] for r in rows] == ["m2"]
