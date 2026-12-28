# server/tests/test_static_serve.py
"""Same-origin static serving of the SIGNED client bundle + B5 verify-before-serve.

Proves the deployment gap is closed (spec C1 / amendment B5):
  * a VALID signed release is served same-origin (index.html + hashed assets) WITH
    the B6 security headers on the served HTML + assets,
  * a TAMPERED asset (one flipped byte) makes the server REFUSE to serve it (fail
    closed — it refuses to START), proving B5's client-integrity guarantee,
  * an UNLISTED file in the release dir is refused (no smuggled asset),
  * the SPA fallback serves index.html for an unknown non-API GET path,
  * the API routes still work AND take precedence over the static catch-all,
  * with SECURECHAT_CLIENT_DIST unset the server behaves EXACTLY as before.

The release is built+signed ONCE by deploy/build_release.sh against the pinned
public key, then COPIED into each test's tmp dir so a test can mutate the copy
without touching the committed dist. The signature is over the manifest bytes made
with the off-repo owner key (already produced into client/dist by the build), so we
copy the verified, signed artifact set verbatim.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from _securechat_testkit import (  # type: ignore[import-not-found]
    EXPECTED_ORIGIN,
    IDMAP,
    SELF_IPS,
    Harness,
    fake_whois,
    make_ephemeral_signed_release,
)
from fastapi.testclient import TestClient
from securechat_server.app import create_app
from securechat_server.config import Config
from securechat_server.db import Db
from securechat_server.release import ReleaseVerificationError

TEST_HOST = "testserver"


def _copy_release(dst: Path) -> Path:
    rel, pub = make_ephemeral_signed_release(dst)
    # Stash the ephemeral pubkey next to the release so `_make_app` finds it cleanly.
    _LAST_PUBKEY[rel] = pub
    return rel


_LAST_PUBKEY: dict[Path, Path] = {}


def _make_app(client_dist: Path | None, db: Db, blob_dir: str):
    pubkey = _LAST_PUBKEY.get(client_dist) if client_dist is not None else None
    cfg = Config(
        data_dir=blob_dir,
        port=8787,
        identity_map_path=None,
        expected_origin=EXPECTED_ORIGIN,
        allowed_hosts=[TEST_HOST],
        client_dist=client_dist,
        release_pubkey_path=pubkey,
    )
    return create_app(
        config=cfg,
        db=db,
        blob_data_dir=blob_dir,
        identity_map=IDMAP,
        whois=fake_whois,
        self_ips=SELF_IPS,
    )


@pytest.fixture()
def db_and_dir(tmp_path):
    db = Db(str(tmp_path / "securechat.sqlite"))
    db.init_schema()
    blob_dir = str(tmp_path / "blobs")
    yield db, blob_dir
    db.close()


def _get(client: TestClient, path: str):
    return client.get(path, headers={"Host": TEST_HOST})


# ---------------------------------------------------------------------------------
# A valid signed release: serves the bundle same-origin, with the B6 headers.
# ---------------------------------------------------------------------------------
def test_valid_release_serves_index_with_security_headers(tmp_path, db_and_dir):
    db, blob_dir = db_and_dir
    rel = _copy_release(tmp_path)
    app, _ctx = _make_app(rel, db, blob_dir)
    client = TestClient(app)

    r = _get(client, "/")
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/html")
    assert b'<div id="app">' in r.content  # the SPA mount point
    # The B6 hardening headers MUST ride on the served HTML.
    csp = r.headers.get("content-security-policy", "")
    assert "script-src 'self' 'wasm-unsafe-eval'" in csp
    assert "require-trusted-types-for 'script'" in csp
    assert r.headers.get("x-content-type-options") == "nosniff"
    assert r.headers.get("cross-origin-resource-policy") == "same-origin"


def test_valid_release_serves_hashed_assets_with_headers(tmp_path, db_and_dir):
    db, blob_dir = db_and_dir
    rel = _copy_release(tmp_path)
    app, _ctx = _make_app(rel, db, blob_dir)
    client = TestClient(app)

    # Discover the hashed JS + CSS asset paths from the served index.html.
    index = _get(client, "/").text
    import re

    js = re.search(r'src="(/assets/[^"]+\.js)"', index)
    css = re.search(r'href="(/assets/[^"]+\.css)"', index)
    assert js and css, index

    rjs = _get(client, js.group(1))
    assert rjs.status_code == 200
    assert rjs.headers["content-type"].startswith("text/javascript")
    assert rjs.headers.get("x-content-type-options") == "nosniff"
    assert len(rjs.content) > 0

    rcss = _get(client, css.group(1))
    assert rcss.status_code == 200
    assert rcss.headers["content-type"].startswith("text/css")


def test_spa_fallback_for_unknown_non_api_path(tmp_path, db_and_dir):
    db, blob_dir = db_and_dir
    rel = _copy_release(tmp_path)
    app, _ctx = _make_app(rel, db, blob_dir)
    client = TestClient(app)

    r = _get(client, "/some/client/route")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/html")
    assert b'<div id="app">' in r.content  # the SPA shell, not a 404


def test_unknown_asset_path_falls_back_not_served(tmp_path, db_and_dir):
    """A GET for an /assets/ path NOT in the verified manifest is never served as an
    asset — it gets the SPA shell (text/html), never arbitrary bytes off disk."""
    db, blob_dir = db_and_dir
    rel = _copy_release(tmp_path)
    app, _ctx = _make_app(rel, db, blob_dir)
    client = TestClient(app)

    r = _get(client, "/assets/not-a-real-asset.js")
    # Not served as JS; SPA fallback HTML instead (served set is the in-memory
    # allowlist, never a disk read).
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/html")


def test_traversal_path_falls_back_not_served(tmp_path, db_and_dir):
    """A path-traversal attempt never escapes the verified allowlist."""
    db, blob_dir = db_and_dir
    rel = _copy_release(tmp_path)
    app, _ctx = _make_app(rel, db, blob_dir)
    client = TestClient(app)

    # TestClient/httpx normalizes ../, so hit the catch-all with an encoded attempt
    # AND a clearly-out-of-set path; both must yield the SPA shell, never a secret.
    for p in ("/static/../../etc/passwd", "/%2e%2e/%2e%2e/etc/passwd"):
        r = _get(client, p)
        assert r.status_code in (200, 404)
        if r.status_code == 200:
            assert r.headers["content-type"].startswith("text/html")
            assert b"root:" not in r.content


# ---------------------------------------------------------------------------------
# B5: a tampered asset (flip a byte) makes the server REFUSE to serve (fail closed).
# ---------------------------------------------------------------------------------
def test_tampered_asset_refuses_to_start(tmp_path, db_and_dir):
    db, blob_dir = db_and_dir
    rel = _copy_release(tmp_path)
    # Flip a byte in the JS asset WITHOUT updating the signed manifest -> the asset
    # hash no longer matches the signature-anchored manifest.
    js = next((rel / "assets").glob("*.js"))
    data = bytearray(js.read_bytes())
    data[0] ^= 0xFF
    js.write_bytes(bytes(data))

    with pytest.raises(ReleaseVerificationError):
        _make_app(rel, db, blob_dir)


def test_tampered_manifest_refuses_to_start(tmp_path, db_and_dir):
    """Editing the manifest (even to match a tampered asset) breaks the signature."""
    db, blob_dir = db_and_dir
    rel = _copy_release(tmp_path)
    manifest = rel / "release-manifest.json"
    data = manifest.read_text()
    manifest.write_text(data.replace('"version": "1"', '"version": "2"', 1))

    with pytest.raises(ReleaseVerificationError):
        _make_app(rel, db, blob_dir)


def test_unlisted_file_in_release_refuses_to_start(tmp_path, db_and_dir):
    """A served file present on disk but ABSENT from the signed manifest is a
    smuggled asset -> refuse to start (B5 step 3)."""
    db, blob_dir = db_and_dir
    rel = _copy_release(tmp_path)
    (rel / "assets" / "extra-unlisted.js").write_text("x")

    with pytest.raises(ReleaseVerificationError):
        _make_app(rel, db, blob_dir)


def test_symlink_in_release_refuses_to_start(tmp_path, db_and_dir):
    """A symlink in the release dir (invisible to a -type f scan, followable by a
    static server) -> refuse to start."""
    db, blob_dir = db_and_dir
    rel = _copy_release(tmp_path)
    secret = tmp_path / "secret.txt"
    secret.write_text("off-tree secret")
    (rel / "assets" / "link.js").symlink_to(secret)

    with pytest.raises(ReleaseVerificationError):
        _make_app(rel, db, blob_dir)


def test_missing_signature_refuses_to_start(tmp_path, db_and_dir):
    db, blob_dir = db_and_dir
    rel = _copy_release(tmp_path)
    (rel / "release-manifest.json.sig").unlink()

    with pytest.raises(ReleaseVerificationError):
        _make_app(rel, db, blob_dir)


# ---------------------------------------------------------------------------------
# The API routes still work + take precedence over the static catch-all.
# ---------------------------------------------------------------------------------
def test_api_routes_unchanged_with_static_serving(tmp_path, db_and_dir):
    db, blob_dir = db_and_dir
    rel = _copy_release(tmp_path)
    app, _ctx = _make_app(rel, db, blob_dir)

    # A real authenticated /me still works through the full handshake.
    store = app.state.challenge_store
    h = Harness(app, store, "alice")
    h.authenticate()
    assert h.init_identity().status_code == 200
    me = h.get("/me")
    assert me.status_code == 200, me.text

    # The catch-all does NOT shadow an API path: an unknown /identity/* subpath
    # returns the API surface's 404, never the SPA shell.
    client = TestClient(app)
    r = _get(client, "/identity/nope")
    assert r.status_code == 404
    assert b'<div id="app">' not in r.content


def test_static_get_needs_no_session(tmp_path, db_and_dir):
    """B4: static GETs are exempt from the auth session + challenge. The app shell
    loads with NO session header (otherwise the browser could never bootstrap)."""
    db, blob_dir = db_and_dir
    rel = _copy_release(tmp_path)
    app, _ctx = _make_app(rel, db, blob_dir)
    client = TestClient(app)
    # No Origin, no session, no challenge — a fresh browser GET of the app shell.
    r = client.get("/", headers={"Host": TEST_HOST})
    assert r.status_code == 200
    assert b'<div id="app">' in r.content


# ---------------------------------------------------------------------------------
# Unset SECURECHAT_CLIENT_DIST: unchanged API-only behavior (the 245-test contract).
# ---------------------------------------------------------------------------------
def test_no_client_dist_is_api_only_unchanged(db_and_dir):
    db, blob_dir = db_and_dir
    app, _ctx = _make_app(None, db, blob_dir)
    client = TestClient(app)
    # No static serving: GET / is not a served route -> 404 (the prior behavior).
    r = client.get("/", headers={"Host": TEST_HOST})
    assert r.status_code == 404
    # API still works.
    store = app.state.challenge_store
    h = Harness(app, store, "alice")
    h.authenticate()
    assert h.init_identity().status_code == 200
    assert h.get("/me").status_code == 200
    # The release handle is absent.
    assert getattr(app.state, "release", None) is None
