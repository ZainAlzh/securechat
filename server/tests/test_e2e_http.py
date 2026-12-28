# server/tests/test_e2e_http.py
"""LIVE HTTP+WS end-to-end against the FULLY-wired server (create_app).

This is the wire-contract complement to the browser e2e (client/e2e/full-flow.spec.ts):
it exercises the COMPLETE relay path end to end against the SAME hardened app the
deploy uses — `create_app()` (REST API + blob store + WS push + the B6/B11 hardening
middleware), driven through the REAL challenge handshake (the testkit Harness). It
proves the two paths the pure-browser run cannot (a live WS push to a second member,
and the blob round-trip) plus membership denial — for REAL, over the wire.

The relay is a BLIND relay: it never decrypts. So "end to end" here means the server
delivers the EXACT opaque sealed envelope + the EXACT blob bytes unchanged, live-pushes
the same envelope to connected members, and enforces membership. The client-side
encrypt/decrypt of those opaque bytes is proven by the 187 client component tests; this
asserts the server half of the same contract.

Only the IP->account resolution is faked (the testkit's fake whois + seeded IDMAP +
SELF_IPS) — exactly as every other server test does; the handshake, origin guard,
membership, blobs, and WS ticket all run for real.
"""

from __future__ import annotations

import os
import tempfile

import pytest
from _securechat_testkit import (  # type: ignore[import-not-found]
    EXPECTED_ORIGIN,
    IDMAP,
    SELF_IPS,
    Harness,
    b64,
    fake_whois,
)
from securechat_server.app import create_app
from securechat_server.config import Config
from securechat_server.db import Db

# The Host the TestClient sends by default — TrustedHostMiddleware must allow it.
TEST_HOST = "testserver"


@pytest.fixture()
def live_app():
    """The FULLY-wired hardened app (api + blobs + ws + middleware), via create_app,
    backed by a fresh tmp DB + blob dir, with the test identity map / fake whois (the
    same wiring test_hardening uses — an explicit Config so TrustedHost allows the
    TestClient's `testserver` Host and the origin guard matches EXPECTED_ORIGIN).
    Yields (app, ctx)."""
    fd, path = tempfile.mkstemp(suffix=".sqlite")
    os.close(fd)
    data_dir = tempfile.mkdtemp(prefix="securechat-e2e-http-")
    db = Db(path)
    db.init_schema()
    cfg = Config(
        data_dir=path,
        port=8787,
        identity_map_path=None,
        expected_origin=EXPECTED_ORIGIN,
        allowed_hosts=[TEST_HOST],
    )
    app, ctx = create_app(
        config=cfg,
        db=db,
        blob_data_dir=data_dir,
        identity_map=IDMAP,
        whois=fake_whois,
        self_ips=SELF_IPS,
    )
    try:
        yield app, ctx
    finally:
        db.close()
        os.unlink(path)


def _harness(app, user: str) -> Harness:
    """A challenge-authenticated + identity-init'd Harness for `user` on the live app."""
    # The full app uses the testkit's EXPECTED_ORIGIN; the Harness sends that origin.
    store = app.state.challenge_store
    h = Harness(app, store, user)
    h.authenticate()
    r = h.init_identity()
    assert r.status_code == 200, r.text
    return h


def _envelope(conv_id: str, sender: str, members: list[str], *, seq: int = 1, body_tag: str = "ct") -> dict:
    """A well-formed opaque envelope. `sealed` is one ciphertext copy per member — the
    relay stores/relays it verbatim and never decrypts (blind relay)."""
    return {
        "v": 1,
        "convId": conv_id,
        "msgId": f"{conv_id}-{seq}-{body_tag}",
        "senderId": sender,
        "senderKeyId": "k",
        "seq": seq,
        "sealed": {m: b64(f"sealed-{m}-{body_tag}".encode()) for m in members},
        "signature": b64(b"sig"),
    }


def test_post_then_get_round_trips_the_exact_sealed_envelope(live_app):
    """alice POSTs a sealed envelope to alice|carol; carol GETs the SAME opaque bytes
    back (the relay stored + returned it verbatim — blind relay)."""
    app, _ctx = live_app
    z = _harness(app, "alice")
    a = _harness(app, "carol")

    env = _envelope("alice|carol", "alice", ["alice", "carol"], body_tag="hello")
    r = z.post("/conversations/alice|carol/messages", json={"envelope": env})
    assert r.status_code == 200, r.text

    got = a.get("/conversations/alice|carol/messages?since=0")
    assert got.status_code == 200, got.text
    msgs = got.json()["messages"]
    assert len(msgs) == 1
    # The relay returned the EXACT sealed copies it was given (no transform).
    assert msgs[0]["sealed"] == env["sealed"]
    assert msgs[0]["msgId"] == env["msgId"]
    assert msgs[0]["senderId"] == "alice"


def test_live_ws_push_to_a_connected_member(live_app):
    """A POST'd message is LIVE-pushed over the WS to a connected member (the deferred
    2.5/2.7 wiring in create_app: on_message -> hub.broadcast_envelope). carol opens
    the socket, alice POSTs, carol receives the SAME opaque envelope live."""
    app, _ctx = live_app
    z = _harness(app, "alice")
    a = _harness(app, "carol")

    with a.ws_connect() as ws:
        hello = ws.receive_json()
        assert hello["type"] == "presence"  # online/hello frame first

        env = _envelope("alice|carol", "alice", ["alice", "carol"], body_tag="live")
        r = z.post("/conversations/alice|carol/messages", json={"envelope": env})
        assert r.status_code == 200, r.text

        pushed = ws.receive_json()
        assert pushed["type"] == "message"
        assert pushed["convId"] == "alice|carol"
        assert pushed["envelope"]["msgId"] == env["msgId"]
        # Only the opaque envelope travels — ciphertext + signature, no plaintext.
        assert pushed["envelope"]["sealed"] == env["sealed"]


def test_blob_round_trips_exact_bytes(live_app):
    """An opaque encrypted blob uploaded by alice to alice|carol is returned byte-for-byte
    (the image-attachment transport). The relay never inspects the bytes."""
    app, _ctx = live_app
    z = _harness(app, "alice")

    ciphertext = bytes(range(256)) * 8  # 2 KiB of opaque "ciphertext"
    up = z.upload_blob("alice|carol", ciphertext, filename="evil-name-ignored.png")
    assert up.status_code == 200, up.text
    blob_id = up.json()["blobId"]

    got = z.get(f"/blobs/{blob_id}")
    assert got.status_code == 200, got.text
    assert got.content == ciphertext  # exact bytes, octet-stream
    assert got.headers.get("content-type", "").startswith("application/octet-stream")


def test_cross_dm_denial_no_ciphertext_leak(live_app):
    """bob is NOT a member of alice|carol. A real authenticated GET as bob is denied
    and leaks no ciphertext (the cross-DM containment, B8)."""
    app, _ctx = live_app
    z = _harness(app, "alice")
    _a = _harness(app, "carol")
    bob = _harness(app, "bob")

    # Put a real message in alice|carol so there IS ciphertext that must not leak.
    env = _envelope("alice|carol", "alice", ["alice", "carol"], body_tag="secret")
    assert z.post("/conversations/alice|carol/messages", json={"envelope": env}).status_code == 200

    denied = bob.get("/conversations/alice|carol/messages?since=0")
    assert denied.status_code == 403, denied.text
    body = denied.text
    assert "sealed" not in body
    assert env["sealed"]["alice"] not in body
    assert env["sealed"]["carol"] not in body


def test_pre_auth_bootstrap_serves_only_the_resolving_users_own_blob(live_app):
    """The PRE-AUTH returning-login route (GET /identity/bootstrap), over the FULLY-
    wired hardened app: a fresh browser (no verified session) gets ITS OWN wrapped
    blob, never another user's, and the user is derived strictly from the source IP."""
    from fastapi.testclient import TestClient

    from _securechat_testkit import ACCOUNT_IP  # type: ignore[import-not-found]

    app, _ctx = live_app
    z = _harness(app, "alice")  # inits alice's identity over the real handshake
    _a = _harness(app, "carol")  # carol also has an identity

    read_headers = {
        "Origin": EXPECTED_ORIGIN,
        "Sec-Fetch-Site": "same-origin",
        "X-SecureChat": "1",
        "Host": TEST_HOST,
    }

    # A brand-new client from alice's IP, NO session header, NO prior handshake.
    alice_fresh = TestClient(app, client=(ACCOUNT_IP["alice"], 33333))
    r = alice_fresh.get("/identity/bootstrap", headers=read_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["userId"] == "alice"
    assert body["initialized"] is True
    assert isinstance(body["ciphertext"], str) and body["ciphertext"]

    # carol's own blob, from carol's IP — must be carol's, never alice's.
    carol_fresh = TestClient(app, client=(ACCOUNT_IP["carol"], 33334))
    ra = carol_fresh.get("/identity/bootstrap", headers=read_headers)
    assert ra.status_code == 200, ra.text
    assert ra.json()["userId"] == "carol"
    assert body["ciphertext"] not in ra.text  # no cross-user blob leak

    # A client-supplied userId is ignored (whois decides) — carol cannot fetch alice's.
    rq = carol_fresh.get("/identity/bootstrap?userId=alice", headers=read_headers)
    assert rq.status_code == 200, rq.text
    assert rq.json()["userId"] == "carol"
    assert body["ciphertext"] not in rq.text

    # A loopback source IP (a local process on the box) is rejected pre-auth.
    loopback = TestClient(app, client=("127.0.0.1", 33335))
    rl = loopback.get("/identity/bootstrap", headers=read_headers)
    assert rl.status_code == 401, rl.text
    assert body["ciphertext"] not in rl.text

    # The B6 hardening headers ride on the pre-auth response too (no plaintext path).
    assert "content-security-policy" in {k.lower() for k in r.headers.keys()}
    assert r.headers.get("cross-origin-resource-policy") == "same-origin"


def test_served_client_bundle_is_signature_verified(live_app):
    """B5 / spec C1, asserted on the SAME fully-wired hardened app the deploy uses:
    when a SIGNED release is configured, the server serves the client SAME-ORIGIN
    (index.html with the B6 headers); a TAMPERED asset makes the server refuse to
    start (fail closed — never serves an unverified byte).

    `live_app` is API-only (no client dist), so this builds a SECOND hardened app
    pointed at a verified signed release copy. It does NOT change `live_app`.
    """
    from pathlib import Path

    from _securechat_testkit import make_ephemeral_signed_release  # type: ignore[import-not-found]
    from fastapi.testclient import TestClient
    from securechat_server.app import create_app
    from securechat_server.config import Config
    from securechat_server.db import Db
    from securechat_server.release import ReleaseVerificationError

    tmp = tempfile.mkdtemp(prefix="securechat-b5-")
    rel, pubkey = make_ephemeral_signed_release(Path(tmp))

    def _app(dist):
        db = Db(str(Path(tmp) / "b5.sqlite"))
        db.init_schema()
        cfg = Config(
            data_dir=tmp,
            port=8787,
            identity_map_path=None,
            expected_origin=EXPECTED_ORIGIN,
            allowed_hosts=[TEST_HOST],
            client_dist=dist,
            release_pubkey_path=pubkey,
        )
        return create_app(
            config=cfg, db=db, blob_data_dir=tmp, identity_map=IDMAP,
            whois=fake_whois, self_ips=SELF_IPS,
        )

    # Valid signed release -> served same-origin WITH the B6 CSP on the HTML.
    app, _ctx = _app(rel)
    client = TestClient(app)
    r = client.get("/", headers={"Host": TEST_HOST})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/html")
    assert "script-src 'self' 'wasm-unsafe-eval'" in r.headers.get("content-security-policy", "")
    assert b'<div id="app">' in r.content

    # Tamper one byte in the JS asset -> the server REFUSES to start (B5 fail-closed).
    js = next((rel / "assets").glob("*.js"))
    data = bytearray(js.read_bytes())
    data[0] ^= 0xFF
    js.write_bytes(bytes(data))
    with pytest.raises(ReleaseVerificationError):
        _app(rel)


def test_full_security_headers_on_a_real_response(live_app):
    """The B6 hardening headers ride on a real authenticated response (the CSP carries
    'wasm-unsafe-eval' so the libsodium WASM module can compile in the browser)."""
    app, _ctx = live_app
    z = _harness(app, "alice")
    r = z.get("/me")
    assert r.status_code == 200, r.text
    csp = r.headers.get("content-security-policy", "")
    assert "script-src 'self' 'wasm-unsafe-eval'" in csp
    assert "'unsafe-inline'" not in csp
    # The narrow wasm directive must NOT have brought in the broad eval grant.
    assert "'unsafe-eval'" not in csp.replace("'wasm-unsafe-eval'", "")
    assert "require-trusted-types-for 'script'" in csp
