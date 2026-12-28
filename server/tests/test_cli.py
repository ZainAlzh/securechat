"""End-to-end tests for the `securechat-admin` operator CLI."""

from __future__ import annotations

import json
from pathlib import Path

from securechat_server.cli import main
from securechat_server.db import Db


def test_cli_release_keygen_sign_and_verify(tmp_path: Path, capsys) -> None:
    dist = tmp_path / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_text("<!doctype html><html></html>\n", encoding="utf-8")
    (dist / "assets" / "app.js").write_text("console.log('ok');\n", encoding="utf-8")
    priv = tmp_path / "priv.pem"
    pub = tmp_path / "pub.pem"

    assert main(["gen-release-key", "--priv", str(priv), "--pub", str(pub)]) == 0
    gen_out = json.loads(capsys.readouterr().out)
    assert Path(gen_out["privateKey"]).is_file()
    assert Path(gen_out["publicKey"]).is_file()

    assert main([
        "sign-release",
        "--dist", str(dist),
        "--key", str(priv),
        "--pubkey", str(pub),
        "--version", "1.0.0",
    ]) == 0
    sign_out = json.loads(capsys.readouterr().out)
    assert sign_out["version"] == "1.0.0"
    assert sign_out["files"] == 2

    assert main(["verify-release", "--dist", str(dist), "--pubkey", str(pub)]) == 0
    ver_out = json.loads(capsys.readouterr().out)
    assert ver_out["release_hash"] == sign_out["release_hash"]


def test_cli_confirm_key_promotes_pending_rotation(tmp_path: Path, capsys) -> None:
    db_path = tmp_path / "securechat.sqlite"
    with Db(str(db_path)) as db:
        db.init_schema()
        db.init_identity_atomic(
            user_id="alice",
            x25519_pub="box-old",
            ed25519_pub="sign-old",
            key_id="kid-old",
            wrapped_privkeys=b"old-blob",
            kdf_salt="salt-old",
            kdf_ops=2,
            kdf_mem=65536,
            kdf_alg=2,
            kdf_nonce="nonce-old",
        )
        db.append_key_history(
            "alice",
            "kid-new",
            "sign-new",
            status="pending",
            x25519_pub="box-new",
            wrapped_privkeys=b"new-blob",
            kdf_salt="salt-new",
            kdf_ops=2,
            kdf_mem=65536,
            kdf_alg=2,
            kdf_nonce="nonce-new",
        )

    assert main(["confirm-key", "--db", str(db_path), "--user", "alice", "--key-id", "kid-new"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out == {"confirmed": True, "userId": "alice", "keyId": "kid-new"}
    with Db(str(db_path)) as db:
        assert db.current_key_id("alice") == "kid-new"
        assert db.is_send_blocked("alice") is False


def test_cli_gc_blobs_runs_cleanly(tmp_path: Path, capsys) -> None:
    db_path = tmp_path / "securechat.sqlite"
    blobs_dir = tmp_path / "blobs"
    blobs_dir.mkdir()
    assert main(["gc-blobs", "--db", str(db_path), "--blobs-dir", str(blobs_dir), "--ttl-seconds", "3600"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out == {"deleted": 0}
