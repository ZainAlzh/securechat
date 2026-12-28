"""Shared test helpers for the SecureChat membership-API integration tests.

This module is imported by BARE NAME (`import _securechat_testkit`) from the test
files, NOT as `tests._securechat_testkit`. Under pytest's default prepend import
mode the test directory is placed on `sys.path`, so a uniquely-named sibling
module is importable directly. We deliberately do NOT make `tests/` a package
(no `__init__.py`): the venv already ships an unrelated top-level `tests` package
that would shadow ours, and the lab's pytest layout rule forbids adding one.

It builds a wired FastAPI app (membership API + challenge store + a tmp sqlite
DB) and a `Harness` that drives the full Tailscale-identity + Ed25519-challenge +
origin handshake. The whois injector is FAKE: it maps a TestClient's presented
source IP to a tailnet login (mirroring the real `tailscale whois` mapping), so a
test can act as a specific account by connecting "from" that account's tailnet IP.
"""

from __future__ import annotations

import base64
import os
import tempfile

import nacl.encoding
import nacl.hash
from fastapi import FastAPI
from fastapi.testclient import TestClient
from nacl.public import PrivateKey
from nacl.signing import SigningKey

EXPECTED_ORIGIN = "https://securechat.tailnet.ts.net"

# Each account is reachable from its own (fake) tailnet source IP.
ACCOUNT_IP = {
    "alice": "100.64.0.30",
    "bob": "100.64.0.10",
    "carol": "100.64.0.20",
}
LOGIN = {
    "alice": "alice@example.invalid",
    "bob": "bob@example.invalid",
    "carol": "carol@example.invalid",
}
IDMAP = {
    LOGIN["alice"]: {"userId": "alice", "role": "owner"},
    LOGIN["bob"]: {"userId": "bob", "role": "contractor"},
    LOGIN["carol"]: {"userId": "carol", "role": "contractor"},
}
SELF_IPS = {"100.64.0.1"}  # relay-host's own tailnet IP (must be rejected)

WRITE_HEADERS = {
    "Origin": EXPECTED_ORIGIN,
    "Sec-Fetch-Site": "same-origin",
    "X-SecureChat": "1",
}

SESSION_HEADER = "X-SecureChat-Session"


def b64(raw: bytes) -> str:
    """Encode like the BROWSER does — libsodium URLSAFE_NO_PADDING (base64url, no
    `=` pad), mirroring `client/src/crypto/b64.ts`. Using STANDARD base64 here is
    exactly what hid the wire-format bug (the server speaks base64url at every
    wire site), so the tests MUST feed the server the same bytes a browser sends."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64decode(s: str) -> bytes:
    """Decode like the BROWSER does — base64url, re-adding the stripped `=` pad
    (libsodium accepts the no-padding form). The mirror of `b64()` for values the
    server now ENCODES as base64url (the challenge nonce, the roaming wrapped blob)."""
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class FakeClock:
    """A deterministic monotonic clock for session-expiry tests (Finding 2).

    Call it like `time.time()` (it is callable and returns the current fake
    epoch seconds); `advance()` moves it forward so a test can step past a TTL
    without sleeping.
    """

    def __init__(self, start: float = 1_000_000.0):
        self._now = float(start)

    def __call__(self) -> float:
        return self._now

    def advance(self, seconds: float) -> None:
        self._now += float(seconds)


def _ip_to_login(ip: str) -> str | None:
    for user, account_ip in ACCOUNT_IP.items():
        if account_ip == ip:
            return LOGIN[user]
    return None


def fake_whois(ip: str) -> dict:
    login = _ip_to_login(ip)
    if login is None:
        return {"UserProfile": {"LoginName": "stranger@nowhere"}}
    return {"UserProfile": {"LoginName": login}}


def compute_key_id(sign_pub_b64: str, box_pub_b64: str) -> str:
    """Compute the keyId EXACTLY as the browser client does (Finding 3 / spec H2):
      keyId = b64encode(crypto_generichash(8, concat(signPub, boxPub)))
    mirroring `client/src/crypto/identity.ts::computeKeyId`. signPub (32) is
    concatenated BEFORE boxPub (32); the digest is 8 bytes; the output is
    base64url-no-padding. The server pins/verifies the SAME computation, so a test
    bundle MUST carry a keyId that matches its keys or init/rotate now rejects it
    (403). Inputs are the base64url public keys (as posted in the bundle)."""
    sign_pub = _b64decode(sign_pub_b64)
    box_pub = _b64decode(box_pub_b64)
    digest = nacl.hash.blake2b(
        sign_pub + box_pub, digest_size=8, encoder=nacl.encoding.RawEncoder
    )
    return b64(digest)


def make_box_pub(seed: bytes) -> str:
    """A REAL 32-byte X25519 public key (base64url), derived deterministically from
    `seed`. Used in place of the old bogus `box-pub-<user>` byte strings so a
    bundle's keyId (now bound to the actual keys — Finding 3) can be computed and
    accepted. The corresponding secret is irrelevant to these tests (the server is
    a blind relay and never uses a private key)."""
    raw = (seed + b"\x00" * 32)[:32]
    return b64(bytes(PrivateKey(raw).public_key))


def public_bundle(sign_key: SigningKey, user: str) -> dict:
    """A minimal, well-formed PublicBundle for `POST /identity/init`.

    The keyId is now COMPUTED from the actual signPub‖boxPub (Finding 3) so the
    server (which re-derives + verifies it) accepts the bundle."""
    sign_pub = b64(bytes(sign_key.verify_key))
    box_pub = make_box_pub(b"box-pub-" + user.encode())
    return {
        "userId": user,
        "boxPub": box_pub,
        "signPub": sign_pub,
        "keyId": compute_key_id(sign_pub, box_pub),
    }


def wrapped_keys(user: str) -> dict:
    return {
        "userId": user,
        "kdfSalt": b64(b"salt-" + user.encode()),
        "kdfOps": 2,
        "kdfMem": 268435456,
        "kdfAlg": 2,
        "nonce": b64(b"nonce-" + user.encode()),
        "ciphertext": b64(b"wrapped-secret-" + user.encode()),
    }


class Harness:
    """A TestClient bound to one account's (fake) tailnet source IP, with a
    persistent SigningKey, that knows how to run the full challenge handshake."""

    SESSION_HEADER = SESSION_HEADER

    def __init__(self, app: FastAPI, store, user: str):
        self.app = app
        self.user = user
        self.store = store
        self.sign_key = SigningKey.generate()
        self.client = TestClient(app, client=(ACCOUNT_IP[user], 12345))
        self.session_id: str | None = None

    def authenticate(self) -> None:
        """Run the issue -> sign -> verify handshake and remember the session id."""
        sign_pub_b64 = b64(bytes(self.sign_key.verify_key))
        r = self.client.post("/auth/challenge", headers=WRITE_HEADERS)
        assert r.status_code == 200, r.text
        body = r.json()
        self.session_id = body["sessionId"]
        # The server now sends the nonce as base64url-no-padding (the browser
        # decodes it the same way before signing the RAW bytes). Decode it like
        # the browser, sign the raw nonce, and re-encode the signature as base64url.
        nonce = _b64decode(body["nonce"])
        signature = b64(self.sign_key.sign(nonce).signature)
        v = self.client.post(
            "/auth/verify",
            headers={**WRITE_HEADERS, SESSION_HEADER: self.session_id},
            json={"signature": signature, "signPub": sign_pub_b64},
        )
        assert v.status_code == 200, v.text

    def _h(self, extra: dict | None = None) -> dict:
        h: dict = {}
        if self.session_id is not None:
            h[SESSION_HEADER] = self.session_id
        if extra:
            h.update(extra)
        return h

    def get(self, path: str, **kw):
        return self.client.get(path, headers=self._h(kw.pop("headers", None)), **kw)

    def post(self, path: str, **kw):
        headers = self._h({**WRITE_HEADERS, **(kw.pop("headers", None) or {})})
        return self.client.post(path, headers=headers, **kw)

    def init_identity(self):
        return self.post(
            "/identity/init",
            json={
                "bundle": public_bundle(self.sign_key, self.user),
                "wrapped": wrapped_keys(self.user),
            },
        )

    def upload_blob(self, conv_id: str, data: bytes, *, filename: str = "blob.bin"):
        """POST an opaque ciphertext blob (multipart) into `conv_id`.

        Uses the SAME write headers (origin guard) + session header every other
        write does, plus the `X-Conversation` header the blob route reads. The
        filename is sent on purpose so a test can prove the server NEVER uses it.
        """
        headers = self._h({**WRITE_HEADERS, "X-Conversation": conv_id})
        return self.client.post(
            "/blobs",
            headers=headers,
            files={"file": (filename, data, "application/octet-stream")},
        )

    def mint_ws_ticket(self) -> str:
        """Mint a one-use WS ticket via the authenticated REST route (Finding F5).

        The browser cannot set custom headers on a native WebSocket, so the WS
        handshake authenticates with a short-lived, single-use `?ticket=` token
        minted here over the FULL B4-gated REST route (origin + session)."""
        r = self.post("/ws/ticket")
        assert r.status_code == 200, r.text
        return r.json()["ticket"]

    def ws_connect(self):
        """Open the authenticated WebSocket (Task 2.7 / Finding F5) using a one-use
        ticket in the query string (the browser-compatible auth seam).

        Mints a ticket over the authenticated REST route, then connects with
        `?ticket=<token>`. The native WebSocket API cannot set custom headers, so
        the WS path does NOT require X-SecureChat; the ticket (bound to
        {session, user, src_ip, origin}) is what authenticates. Origin/Sec-Fetch
        headers are still sent and checked. Returns the TestClient websocket
        context manager; the caller does `with h.ws_connect() as ws: ...`."""
        ticket = self.mint_ws_ticket()
        # Origin + Sec-Fetch-Site are still checked on the upgrade; X-SecureChat is
        # intentionally OMITTED (a browser cannot send it on a native WebSocket).
        ws_headers = {
            "Origin": EXPECTED_ORIGIN,
            "Sec-Fetch-Site": "same-origin",
        }
        return self.client.websocket_connect(f"/ws?ticket={ticket}", headers=ws_headers)


def build_app(*, session_ttl_s: float | None = None, time_fn=None):
    """Build a FastAPI app with the membership API wired to a fresh tmp DB.

    Returns (app, challenge_store, db, sqlite_path) — the caller is responsible
    for closing the db and removing the temp file. `session_ttl_s` / `time_fn`
    are forwarded to `build_api` so session-expiry tests (Finding 2) can inject a
    short TTL and a deterministic clock.
    """
    from securechat_server.api import build_api
    from securechat_server.challenge import ChallengeStore
    from securechat_server.db import Db

    fd, path = tempfile.mkstemp(suffix=".sqlite")
    os.close(fd)
    db = Db(path)
    db.init_schema()
    store = ChallengeStore()
    app = FastAPI()
    kwargs: dict = {}
    if session_ttl_s is not None:
        kwargs["session_ttl_s"] = session_ttl_s
    if time_fn is not None:
        kwargs["time_fn"] = time_fn
    router = build_api(
        db=db,
        challenge_store=store,
        expected_origin=EXPECTED_ORIGIN,
        identity_map=IDMAP,
        whois=fake_whois,
        self_ips=SELF_IPS,
        **kwargs,
    )
    app.include_router(router)
    # Test-only handle so out-of-band operator actions (e.g. confirm_key, which
    # deliberately has NO HTTP route) can run against the SAME wired DB.
    app.state.db = db
    # Test-only handle to the in-process session table so Finding-2 eviction tests
    # can assert a stale session was actually dropped. `build_api` attaches it to
    # the router it returns (a single dict, per-router — never shared).
    app.state.sessions = router.sessions  # type: ignore[attr-defined]
    return app, store, db, path


def db_from_app(app: FastAPI):
    """Return the DB the given test app is wired to (test-only convenience)."""
    return app.state.db


def make_harness(app_ctx, user: str, *, authed: bool = True, init: bool = True) -> Harness:
    app, store = app_ctx
    h = Harness(app, store, user)
    if authed:
        h.authenticate()
    if init:
        r = h.init_identity()
        assert r.status_code == 200, r.text
    return h


# --------------------------------------------------------------------------- #
# Task 2.6 — wired app with BOTH the membership API (for auth) and the blob    #
# router (sharing the SAME session gate + DB).                                 #
# --------------------------------------------------------------------------- #
def build_blob_app(**blob_kwargs):
    """Build a FastAPI app with the membership API + the blob store wired together.

    The blob router reuses the EXACT B4 session gate the API router exposes
    (`router.require_session`) and the SAME sqlite DB, so a Harness that
    authenticates against the API can immediately call the blob routes. Returns
    (app, challenge_store, db, sqlite_path, blob_data_dir); the caller closes the
    db and removes the temp file. `blob_kwargs` (e.g. `max_blob_bytes`,
    `per_user_quota_bytes`, `global_cap_bytes`) are forwarded to
    `build_blobs_router`.
    """
    from securechat_server.api import build_api, derive_conversations
    from securechat_server.blobs import BlobStore, build_blobs_router
    from securechat_server.challenge import ChallengeStore
    from securechat_server.db import Db

    fd, path = tempfile.mkstemp(suffix=".sqlite")
    os.close(fd)
    db = Db(path)
    db.init_schema()
    store = ChallengeStore()

    data_dir = tempfile.mkdtemp(prefix="securechat-blobs-")
    blob_store = BlobStore(data_dir)
    allowed_convs = derive_conversations(IDMAP)

    app = FastAPI()
    api_router = build_api(
        db=db,
        challenge_store=store,
        expected_origin=EXPECTED_ORIGIN,
        identity_map=IDMAP,
        allowed_conversations=allowed_convs,
        whois=fake_whois,
        self_ips=SELF_IPS,
    )
    app.include_router(api_router)
    blob_router = build_blobs_router(
        db=db,
        blob_store=blob_store,
        require_session=api_router.require_session,  # type: ignore[attr-defined]
        allowed_conversations=allowed_convs,
        **blob_kwargs,
    )
    app.include_router(blob_router)

    # Test-only handles for fixtures/teardown + on-disk-leakage assertions.
    app.state.db = db
    app.state.dbpath = path
    app.state.data_dir = data_dir
    app.state.sessions = api_router.sessions  # type: ignore[attr-defined]
    return app, store, db, path, data_dir


def make_blob_harness(blob_ctx, user: str, *, authed: bool = True, init: bool = True) -> Harness:
    """A Harness authenticated against a blob-wired app (see `build_blob_app`)."""
    app, store = blob_ctx
    h = Harness(app, store, user)
    if authed:
        h.authenticate()
    if init:
        r = h.init_identity()
        assert r.status_code == 200, r.text
    return h


# --------------------------------------------------------------------------- #
# Task 2.7 — wired app with BOTH the membership API (for auth) and the WS      #
# push route (sharing the SAME session gate + DB).                            #
# --------------------------------------------------------------------------- #
def build_ws_app(*, api_kwargs: dict | None = None, **ws_kwargs):
    """Build a FastAPI app with the membership API + the WS push route wired up.

    The WS route reuses the EXACT ticket authenticator the API router exposes
    (`router.authenticate_ws_ticket`) and the SAME session table, so a Harness that
    authenticates against the API can mint a ticket and open the socket. Returns
    (app, challenge_store, db, sqlite_path, hub); the caller closes the db and
    removes the temp file. `ws_kwargs` (e.g. `max_connections_per_ip`) are
    forwarded to `build_ws`; `api_kwargs` (e.g. `time_fn`, `ws_ticket_ttl_s`) are
    forwarded to `build_api` (so ticket-expiry tests can inject a clock + TTL)."""
    from securechat_server.api import build_api, derive_conversations
    from securechat_server.challenge import ChallengeStore
    from securechat_server.db import Db
    from securechat_server.ws import build_ws

    fd, path = tempfile.mkstemp(suffix=".sqlite")
    os.close(fd)
    db = Db(path)
    db.init_schema()
    store = ChallengeStore()
    allowed_convs = derive_conversations(IDMAP)

    app = FastAPI()
    api_router = build_api(
        db=db,
        challenge_store=store,
        expected_origin=EXPECTED_ORIGIN,
        identity_map=IDMAP,
        allowed_conversations=allowed_convs,
        whois=fake_whois,
        self_ips=SELF_IPS,
        **(api_kwargs or {}),
    )
    app.include_router(api_router)

    def _current_sign_pub(user_id: str) -> str | None:
        """The user's CURRENTLY-pinned Ed25519 sign key, or None if no identity —
        the live-revocation oracle the hub uses to drop a socket pinned to a key a
        rotation confirm has since superseded (the WS analog of F1)."""
        ident = db.get_identity(user_id)
        return None if ident is None else ident["ed25519_pub"]

    ws_router, hub = build_ws(
        authenticate_ws_ticket=api_router.authenticate_ws_ticket,  # type: ignore[attr-defined]
        allowed_conversations=allowed_convs,
        current_sign_pub=_current_sign_pub,
        **ws_kwargs,
    )
    app.include_router(ws_router)

    app.state.db = db
    app.state.dbpath = path
    app.state.sessions = api_router.sessions  # type: ignore[attr-defined]
    app.state.hub = hub
    return app, store, db, path, hub


def make_ws_harness(ws_ctx, user: str, *, authed: bool = True, init: bool = True) -> Harness:
    """A Harness authenticated against a WS-wired app (see `build_ws_app`)."""
    app, store, _hub = ws_ctx
    h = Harness(app, store, user)
    if authed:
        h.authenticate()
    if init:
        r = h.init_identity()
        assert r.status_code == 200, r.text
    return h


def make_ephemeral_signed_release(dst):
    """Build and Ed25519-sign a self-contained client release under `dst`.

    Copies `client/dist` when already built; otherwise writes a minimal realistic
    SPA bundle (`index.html`, hashed JS/CSS assets, `manifest.webmanifest`) so
    Python-only CI runs every verify-before-serve test with zero skips.
    Returns `(release_dir, pubkey_pem_path)`.
    """
    import shutil
    from pathlib import Path

    from securechat_server.release_tool import generate_release_keypair, sign_release

    dst = Path(dst)
    rel = dst / "release"
    built = Path(__file__).resolve().parents[2] / "client" / "dist"
    if (built / "index.html").is_file() and (built / "assets").is_dir():
        shutil.copytree(built, rel)
    else:
        (rel / "assets").mkdir(parents=True, exist_ok=True)
        (rel / "index.html").write_text(
            '<!doctype html><html><head><title>SecureChat</title>'
            '<link rel="stylesheet" href="/assets/index-deadbeef.css"></head>'
            '<body><div id="app"></div>'
            '<script type="module" src="/assets/index-deadbeef.js"></script>'
            "</body></html>\n",
            encoding="utf-8",
        )
        (rel / "assets" / "index-deadbeef.js").write_text(
            "console.log('securechat-test-bundle');\n", encoding="utf-8"
        )
        (rel / "assets" / "index-deadbeef.css").write_text(
            "body { margin: 0; }\n", encoding="utf-8"
        )
        (rel / "manifest.webmanifest").write_text('{"name":"SecureChat"}\n', encoding="utf-8")
    priv = dst / "ephemeral-signing.pem"
    pub = dst / "ephemeral-pubkey.pem"
    generate_release_keypair(priv, pub)
    sign_release(rel, priv, version="1", verify_pubkey_path=pub)
    return rel, pub
