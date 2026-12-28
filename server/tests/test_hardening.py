# server/tests/test_hardening.py
"""Tests for the app factory + production hardening (Task 2.8, spec M3 / M7,
amendments B6 / B11).

This is the CAPSTONE integration: `securechat_server.app.create_app` assembles the
REST API (2.5), the blob store (2.6), and the WS push (2.7) behind the SHARED B4
auth + challenge + origin gates, then layers the production hardening on top:

  * B6  — exact security headers on EVERY response (CSP is the source of truth, not
          a meta tag); the blob route keeps its octet-stream + attachment headers.
  * B11 — FastAPI hardening: /docs, /redoc, /openapi.json all 404; TrustedHost
          middleware; strict same-origin CORS (no wildcard); a request-body size
          limit (413); no debug; parameterized SQL; Pydantic extra='forbid'.
  * 2.8 live-push integration — a POST'd message is broadcast to a connected WS
          member (the deferred 2.5/2.7 wiring) as the SAME opaque envelope.
  * M7  — logging hygiene: a forced 500 returns a GENERIC body (no secret /
          internal detail), and secrets never reach the logs.

The wired app under test comes from `create_app`; the handshake harness is the
same one every other server test uses (`_securechat_testkit`).
"""

from __future__ import annotations

import logging
import os
import tempfile

import pytest
from _securechat_testkit import (  # type: ignore[import-not-found]
    ACCOUNT_IP,
    EXPECTED_ORIGIN,
    IDMAP,
    SELF_IPS,
    WRITE_HEADERS,
    Harness,
    b64,
    fake_whois,
    make_harness,
    public_bundle,
    wrapped_keys,
)
from fastapi.testclient import TestClient


# The exact CSP the server MUST send (amendment B6). Header is the source of truth.
# `script-src` carries `'wasm-unsafe-eval'` so the libsodium WebAssembly module can
# compile (without it the browser blocks WASM and all crypto fails). That directive is
# NARROW — it allows WASM compilation only, NOT general JS `eval()` (which would need
# the broader `'unsafe-eval'` we deliberately never grant).
EXPECTED_CSP = (
    "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; object-src 'none'; "
    "base-uri 'none'; frame-ancestors 'none'; form-action 'none'; connect-src 'self'; "
    "img-src 'self' blob:; worker-src 'none'; "
    "require-trusted-types-for 'script'; trusted-types securechat"
)

# The Host TestClient sends by default. TrustedHostMiddleware must allow it for the
# test app (the plan: "default to the tailnet host / localhost for tests").
TEST_HOST = "testserver"


# --------------------------------------------------------------------------- #
# fixture: a fully-wired hardened app (api + blobs + ws + middleware)          #
# --------------------------------------------------------------------------- #
def _build_app(**overrides):
    """Build a hardened app via `create_app`, backed by a fresh tmp sqlite DB +
    tmp blob dir, with the test identity map / fake whois injected.

    Returns (app, store, db, dbpath, data_dir, hub). The caller closes the db and
    removes the temp file.
    """
    from securechat_server.app import create_app
    from securechat_server.config import Config

    fd, path = tempfile.mkstemp(suffix=".sqlite")
    os.close(fd)
    data_dir = tempfile.mkdtemp(prefix="securechat-hard-")

    cfg = Config(
        data_dir=path,  # unused directly here; db is injected below
        port=8787,
        identity_map_path=None,
        expected_origin=EXPECTED_ORIGIN,
        allowed_hosts=[TEST_HOST],
        max_blob_bytes=overrides.pop("max_blob_bytes", 1024),  # small for size tests
        per_user_quota_bytes=overrides.pop("per_user_quota_bytes", 10 * 1024 * 1024),
        global_cap_bytes=overrides.pop("global_cap_bytes", 50 * 1024 * 1024),
        unreferenced_ttl_s=overrides.pop("unreferenced_ttl_s", 3600),
        max_request_bytes=overrides.pop("max_request_bytes", 2048),
    )

    from securechat_server.db import Db

    db = Db(path)
    db.init_schema()

    app, ctx = create_app(
        config=cfg,
        db=db,
        blob_data_dir=data_dir,
        identity_map=IDMAP,
        whois=fake_whois,
        self_ips=SELF_IPS,
        **overrides,
    )
    return app, ctx.challenge_store, db, path, data_dir, ctx.hub


@pytest.fixture()
def hard_ctx():
    app, store, db, dbpath, data_dir, hub = _build_app()
    try:
        yield app, store, hub
    finally:
        db.close()
        os.unlink(dbpath)


def _harness(hard_ctx, user: str, *, authed: bool = True, init: bool = True) -> Harness:
    app, store, _hub = hard_ctx
    h = Harness(app, store, user)
    if authed:
        h.authenticate()
    if init:
        r = h.init_identity()
        assert r.status_code == 200, r.text
    return h


# --------------------------------------------------------------------------- #
# B11 — disable the interactive docs + schema endpoints                        #
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("path", ["/docs", "/redoc", "/openapi.json"])
def test_docs_and_schema_endpoints_are_404(hard_ctx, path):
    app, store, hub = hard_ctx
    c = TestClient(app, client=(ACCOUNT_IP["alice"], 12345))
    r = c.get(path, headers={"Host": TEST_HOST})
    assert r.status_code == 404


# --------------------------------------------------------------------------- #
# B6 — exact security headers on EVERY response (the header is the truth)      #
# --------------------------------------------------------------------------- #
def test_security_headers_on_authenticated_response(hard_ctx):
    h = _harness(hard_ctx, "alice")
    r = h.get("/me")
    assert r.status_code == 200, r.text
    assert r.headers["content-security-policy"] == EXPECTED_CSP
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["referrer-policy"] == "no-referrer"
    assert r.headers["cross-origin-resource-policy"] == "same-origin"


def test_hsts_header_present(hard_ctx):
    """HSTS rides on every response now the origin is HTTPS. Conservative max-age (1
    day), no preload / includeSubDomains, so a cert lapse on the tailnet host cannot
    hard-brick browser access during the first HTTPS rollout."""
    h = _harness(hard_ctx, "alice")
    r = h.get("/me")
    assert r.status_code == 200, r.text
    assert r.headers["strict-transport-security"] == "max-age=86400"


def test_security_headers_on_error_response_too(hard_ctx):
    """Headers must be present even on a rejected (401) response — the middleware
    sets them on EVERY response, not just the happy path."""
    app, store, hub = hard_ctx
    c = TestClient(app, client=(ACCOUNT_IP["alice"], 12345))
    # No session -> 401, but the security headers must still be attached.
    r = c.get("/me", headers={"Host": TEST_HOST})
    assert r.status_code == 401
    assert r.headers["content-security-policy"] == EXPECTED_CSP
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["referrer-policy"] == "no-referrer"
    assert r.headers["cross-origin-resource-policy"] == "same-origin"


def test_blob_fetch_keeps_octet_stream_and_attachment(hard_ctx):
    """The blob route's own Content-Type / Content-Disposition must survive the
    global header middleware (don't clobber the download contract)."""
    z = _harness(hard_ctx, "alice")
    data = b"opaque-ciphertext-bytes"
    up = z.upload_blob("alice|bob", data)
    assert up.status_code == 200, up.text
    blob_id = up.json()["blobId"]
    r = z.get(f"/blobs/{blob_id}")
    assert r.status_code == 200
    assert r.content == data
    assert r.headers["content-type"] == "application/octet-stream"
    assert r.headers["content-disposition"] == "attachment"
    assert r.headers["x-content-type-options"] == "nosniff"
    # The global CSP still rides along.
    assert r.headers["content-security-policy"] == EXPECTED_CSP


# --------------------------------------------------------------------------- #
# B11 — request body size limit (413)                                         #
# --------------------------------------------------------------------------- #
def test_oversized_request_body_is_413(hard_ctx):
    """A JSON body over the configured request-size cap is rejected with 413
    before the route runs (the cap is 2048 bytes in the fixture)."""
    z = _harness(hard_ctx, "alice")
    big = "x" * 5000
    # A well-formed-but-huge message envelope; the body exceeds max_request_bytes.
    env = {
        "v": 1,
        "convId": "alice|bob",
        "msgId": "m-big",
        "senderId": "alice",
        "senderKeyId": "k",
        "seq": 1,
        "sealed": {"alice": big, "bob": big},
        "signature": "sig",
    }
    r = z.post("/conversations/alice|bob/messages", json={"envelope": env})
    assert r.status_code == 413


def test_blob_route_still_caps_oversized_upload_413(hard_ctx):
    """The blob route's own stream cap (max_blob_bytes=1024 in the fixture) must
    still reject an oversized upload as 413 — the global request limit must not
    break (or double-count) the blob stream path."""
    z = _harness(hard_ctx, "alice")
    data = b"a" * 4096  # over the 1024-byte blob cap
    up = z.upload_blob("alice|bob", data)
    assert up.status_code == 413


# --------------------------------------------------------------------------- #
# 2.8 — live push: a POST'd message reaches a connected WS member             #
# --------------------------------------------------------------------------- #
def test_posted_message_is_pushed_to_connected_ws_member(hard_ctx):
    """The deferred 2.5/2.7 integration: after `create_app` wires post_message ->
    hub.broadcast_envelope, a message POSTed by one member is delivered live over
    the WebSocket to the OTHER connected member as the SAME opaque envelope."""
    app, store, hub = hard_ctx
    # Both members must have a pinned identity so sends/contacts work.
    z = _harness(hard_ctx, "alice")
    s = _harness(hard_ctx, "bob")
    with s.ws_connect() as ws:
        assert ws.receive_json()["type"] == "presence"
        env = {
            "v": 1,
            "convId": "alice|bob",
            "msgId": "m-live-1",
            "senderId": "alice",  # ignored server-side; sender is the session
            "senderKeyId": "keyid-alice-b64",
            "seq": 1,
            "sealed": {"alice": "ct_for_alice", "bob": "ct_for_bob"},
            "signature": "sig-b64",
        }
        r = z.post("/conversations/alice|bob/messages", json={"envelope": env})
        assert r.status_code == 200, r.text
        # bob (connected) receives the pushed envelope live.
        pushed = ws.receive_json()
        assert pushed["type"] == "message"
        assert pushed["convId"] == "alice|bob"
        assert pushed["envelope"]["msgId"] == "m-live-1"
        # BLIND RELAY: only the opaque sealed ciphertext + signature travel.
        assert pushed["envelope"]["sealed"] == env["sealed"]
        assert pushed["envelope"]["signature"] == env["signature"]
        # GET parity (Finding 2): the pushed envelope carries the SAME shape a GET
        # would — incl. the server-derived senderId + createdAt.
        assert pushed["envelope"]["senderId"] == "alice"
        assert "createdAt" in pushed["envelope"]
        got = z.get("/conversations/alice|bob/messages?since=0")
        wire = got.json()["messages"][0]
        assert pushed["envelope"]["createdAt"] == wire["createdAt"]
        assert pushed["envelope"].keys() == wire.keys()


def test_post_message_still_persists_when_no_ws_connected(hard_ctx):
    """The live-push wiring must NOT make persistence depend on a live socket: a
    message POSTed with no connected member still inserts and is readable."""
    z = _harness(hard_ctx, "alice")
    _harness(hard_ctx, "bob")  # pin bob's identity too
    env = {
        "v": 1,
        "convId": "alice|bob",
        "msgId": "m-noconn-1",
        "senderId": "alice",
        "senderKeyId": "k",
        "seq": 1,
        "sealed": {"alice": "ct_z", "bob": "ct_s"},
        "signature": "sig",
    }
    r = z.post("/conversations/alice|bob/messages", json={"envelope": env})
    assert r.status_code == 200, r.text
    got = z.get("/conversations/alice|bob/messages?since=0")
    assert got.status_code == 200
    msgs = got.json()["messages"]
    assert [m["msgId"] for m in msgs] == ["m-noconn-1"]


# --------------------------------------------------------------------------- #
# B11 — TrustedHost: a foreign Host header is rejected                         #
# --------------------------------------------------------------------------- #
def test_foreign_host_header_rejected(hard_ctx):
    app, store, hub = hard_ctx
    c = TestClient(app, client=(ACCOUNT_IP["alice"], 12345))
    r = c.get("/me", headers={"Host": "evil.example.com"})
    assert r.status_code == 400  # TrustedHostMiddleware -> 400 Invalid host header


def test_foreign_host_400_still_carries_security_headers(hard_ctx):
    """Finding 1: the hardening wrapper is OUTERMOST, so even TrustedHost's 400
    forged-Host response carries the B6 security headers."""
    app, store, hub = hard_ctx
    c = TestClient(app, client=(ACCOUNT_IP["alice"], 12345))
    r = c.get("/me", headers={"Host": "evil.example.com"})
    assert r.status_code == 400
    assert r.headers["content-security-policy"] == EXPECTED_CSP
    assert r.headers["x-content-type-options"] == "nosniff"


def test_blob_GET_with_oversized_body_is_capped_not_exempt(hard_ctx):
    """Finding 3: only the EXACT `POST /blobs` upload is exempt from the global body
    cap. A `GET /blobs/{id}` carrying an oversized body is still subject to the
    global request-size cap (2048 in the fixture) -> 413."""
    z = _harness(hard_ctx, "alice")
    # A GET with a 5000-byte body (well over the 2048 global cap). httpx allows a
    # body on GET via the `content=` kwarg; the size guard must still 413 it.
    r = z.client.request(
        "GET",
        "/blobs/some-id",
        headers={**z._h(), "Host": TEST_HOST},
        content=b"x" * 5000,
    )
    assert r.status_code == 413


def test_post_to_nonexistent_blobs_subpath_is_capped(hard_ctx):
    """Finding 3: `POST /blobs/not-a-route` is NOT the exempt exact path, so an
    oversized body is capped by the global guard (413), not silently exempt."""
    z = _harness(hard_ctx, "alice")
    r = z.client.request(
        "POST",
        "/blobs/not-a-route",
        headers={**z._h(), **WRITE_HEADERS, "Host": TEST_HOST},
        content=b"y" * 5000,
    )
    assert r.status_code == 413


# --------------------------------------------------------------------------- #
# M7 — logging hygiene + generic 500                                          #
# --------------------------------------------------------------------------- #
def test_insert_failure_is_generic_409_no_secret_detail(hard_ctx, monkeypatch):
    """If the durable insert raises a secret-bearing error, `post_message` maps it
    to a GENERIC 409 — the secret never reaches the client body (M7)."""
    app, store, hub = hard_ctx
    z = _harness(hard_ctx, "alice")
    _harness(hard_ctx, "bob")

    secret_marker = "TOPSECRET-PLAINTEXT-LEAK-MARKER"

    def boom(*a, **k):
        raise RuntimeError(secret_marker)

    # The factory exposes the wired db on app.state (parity with the test harness).
    # post_message now inserts via the atomic send-block-aware method (Finding F4),
    # so patch THAT to simulate an insert failure carrying a secret-shaped message.
    monkeypatch.setattr(z.app.state.db, "insert_message_unless_send_blocked", boom)

    env = {
        "v": 1,
        "convId": "alice|bob",
        "msgId": "m-err",
        "senderId": "alice",
        "senderKeyId": "k",
        "seq": 1,
        "sealed": {"alice": "ct_z", "bob": "ct_s"},
        "signature": "sig",
    }
    r = z.post("/conversations/alice|bob/messages", json={"envelope": env})
    assert r.status_code == 409
    assert secret_marker not in r.text


def test_500_log_uses_route_template_not_identity_path(hard_ctx, monkeypatch, caplog):
    """Finding 4 + M7: a 500 on an identity-bearing path logs the ROUTE TEMPLATE
    (`/conversations/{conv_id}/messages`), never the real `/conversations/alice|bob/
    messages` (which embeds user identities), and never the exception message."""
    z = _harness(hard_ctx, "alice")
    _harness(hard_ctx, "bob")

    secret = "EXC-MESSAGE-SECRET-7c1a"

    def boom(*a, **k):
        raise RuntimeError(secret)

    # `is_send_blocked` is called in post_message BEFORE the insert try/except, so a
    # raise here escapes to the hardening middleware's generic-500 boundary.
    monkeypatch.setattr(z.app.state.db, "is_send_blocked", boom)

    env = {
        "v": 1,
        "convId": "alice|bob",
        "msgId": "m-x",
        "senderId": "alice",
        "senderKeyId": "k",
        "seq": 1,
        "sealed": {"alice": "ct_z", "bob": "ct_s"},
        "signature": "sig",
    }
    c = TestClient(
        z.app, client=(ACCOUNT_IP["alice"], 12345), raise_server_exceptions=False
    )
    with caplog.at_level("ERROR", logger="securechat.server"):
        r = c.post(
            "/conversations/alice|bob/messages",
            headers={**z._h(), **WRITE_HEADERS, "Host": TEST_HOST},
            json={"envelope": env},
        )
    assert r.status_code == 500
    assert secret not in r.text
    log_text = "\n".join(rec.getMessage() for rec in caplog.records)
    # The identity-bearing real path must NOT appear; the template must.
    assert "alice|bob" not in log_text
    assert "/conversations/{conv_id}/messages" in log_text
    # The exception MESSAGE (a potential secret) must not be logged either.
    assert secret not in log_text


def test_generic_500_handler_hides_internal_detail(hard_ctx):
    """Hit the generic 500 handler directly via a route that raises an unhandled
    error, and assert the client body is generic (no stack/detail leak)."""
    app, store, hub = hard_ctx

    # Add a throwaway route AFTER build that raises, to exercise the 500 handler.
    secret = "INTERNAL-SECRET-9f3a"

    @app.get("/_boom_test_only")
    def _boom():
        raise RuntimeError(secret)

    c = TestClient(
        app, client=(ACCOUNT_IP["alice"], 12345), raise_server_exceptions=False
    )
    r = c.get("/_boom_test_only", headers={"Host": TEST_HOST})
    assert r.status_code == 500
    assert secret not in r.text
    # The generic body carries no traceback / module path.
    assert "RuntimeError" not in r.text
    assert "Traceback" not in r.text
    # Even the error response carries the security headers.
    assert r.headers["content-security-policy"] == EXPECTED_CSP


# --------------------------------------------------------------------------- #
# all 169 prior behaviors stay intact: a couple of cross-checks via create_app #
# --------------------------------------------------------------------------- #
# --------------------------------------------------------------------------- #
# B11 / Finding 6 — no wildcard host / origin survives config                  #
# --------------------------------------------------------------------------- #
def test_config_rejects_wildcard_origin():
    from securechat_server.config import load_config

    with pytest.raises(ValueError):
        load_config({"SECURECHAT_ORIGIN": "*"})


def test_config_drops_wildcard_host_patterns():
    """A `*` or `*.example.com` host entry is dropped (Starlette TrustedHost treats
    both as wildcard patterns); the safe derived set is used instead."""
    from securechat_server.config import load_config

    cfg = load_config(
        {
            "SECURECHAT_ORIGIN": "https://chat.ts.net",
            "SECURECHAT_ALLOWED_HOSTS": "*.evil.com, *, chat.ts.net",
        }
    )
    assert "*" not in cfg.allowed_hosts
    assert "*.evil.com" not in cfg.allowed_hosts
    assert "chat.ts.net" in cfg.allowed_hosts
    # And a config that is ALL wildcards falls back to the safe derived set.
    cfg2 = load_config(
        {"SECURECHAT_ORIGIN": "https://chat.ts.net", "SECURECHAT_ALLOWED_HOSTS": "*"}
    )
    assert cfg2.allowed_hosts and all("*" not in h for h in cfg2.allowed_hosts)


def test_create_app_rejects_wildcard_origin_in_direct_config():
    """Belt-and-suspenders: a Config built WITHOUT load_config that carries a
    wildcard origin is refused by create_app (Finding 6)."""
    from securechat_server.app import create_app
    from securechat_server.config import Config

    cfg = Config(
        data_dir="/tmp",
        port=8787,
        identity_map_path=None,
        expected_origin="*",
        allowed_hosts=[TEST_HOST],
    )
    with pytest.raises(ValueError):
        create_app(config=cfg, identity_map=IDMAP, whois=fake_whois, self_ips=SELF_IPS)


def test_oversized_preflight_body_is_capped(hard_ctx):
    """Finding 3 caveat: an oversized body on a CORS preflight (OPTIONS) is also
    413'd — the size guard sits above CORS so no over-cap body reaches the app."""
    app, store, hub = hard_ctx
    c = TestClient(app, client=(ACCOUNT_IP["alice"], 12345))
    r = c.request(
        "OPTIONS",
        "/conversations/alice|bob/messages",
        headers={
            "Host": TEST_HOST,
            "Origin": EXPECTED_ORIGIN,
            "Access-Control-Request-Method": "POST",
        },
        content=b"z" * 5000,
    )
    assert r.status_code == 413


def test_non_member_still_cannot_read_foreign_dm(hard_ctx):
    """Per-route authz (the 403 split) survives assembly: carol cannot read
    alice|bob."""
    z = _harness(hard_ctx, "alice")
    _harness(hard_ctx, "bob")
    env = {
        "v": 1,
        "convId": "alice|bob",
        "msgId": "m1",
        "senderId": "alice",
        "senderKeyId": "k",
        "seq": 1,
        "sealed": {"alice": "ct_z", "bob": "ct_s"},
        "signature": "sig",
    }
    assert z.post("/conversations/alice|bob/messages", json={"envelope": env}).status_code == 200
    a = _harness(hard_ctx, "carol")
    r = a.get("/conversations/alice|bob/messages?since=0")
    assert r.status_code == 403
    assert "ct_" not in r.text
