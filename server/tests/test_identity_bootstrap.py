# server/tests/test_identity_bootstrap.py
"""Tests for the PRE-AUTH returning-login wrapped-blob bootstrap route.

`GET /identity/bootstrap` breaks the returning/roaming-login chicken-and-egg: a
browser needs the passphrase-wrapped private-keys blob to unwrap the signing key
that signs the Ed25519 challenge, but the AUTHED `GET /identity/me/wrapped` needs
that key first. The bootstrap route serves the resolved user's OWN blob WITHOUT a
verified session — gated only by the tailnet-IP identity (whois) + the origin
guard + a per-IP rate limit. The blob is passphrase-encrypted (Argon2id) and
already server-stored, so serving it under the IP gate adds no new exposure.

Security properties asserted here (the whole point of the route):
  * returns the resolving user's OWN wrapped blob (matching the authed route);
  * returns {initialized: false} (NOT 404) when that user has no identity yet;
  * derives the user STRICTLY from the source IP — a client-supplied userId is
    ignored (no way to ask for someone else's blob);
  * never leaks ANOTHER user's blob;
  * rejects loopback / LAN / self / non-tailnet source IPs (spec C2), pre-auth;
  * requires the origin guard (no cross-site read);
  * is per-IP rate limited (pre-auth surface) -> 429 once the cap is hit;
  * needs NO verified session (it is reachable before the challenge).
"""

from __future__ import annotations

from fastapi.testclient import TestClient

from _securechat_testkit import (  # type: ignore[import-not-found]
    ACCOUNT_IP,
    EXPECTED_ORIGIN,
    Harness,
    build_app,
    public_bundle,
    wrapped_keys,
)

# Bootstrap forces the FULL origin gate (it is a pre-auth blob read), so it requires
# Origin + Sec-Fetch-Site (same-origin) AND the X-SecureChat custom header — exactly
# what a cross-site page cannot forge. The client sends all three on this GET.
_READ_HEADERS = {
    "Origin": EXPECTED_ORIGIN,
    "Sec-Fetch-Site": "same-origin",
    "X-SecureChat": "1",
}


def _init_alice(app, store) -> dict:
    """Init alice's identity over the real handshake; return the wrapped dict posted."""
    h = Harness(app, store, "alice")
    h.authenticate()
    wrapped = wrapped_keys("alice")
    r = h.post(
        "/identity/init",
        json={"bundle": public_bundle(h.sign_key, "alice"), "wrapped": wrapped},
    )
    assert r.status_code == 200, r.text
    return wrapped


def _build():
    return build_app()


def test_bootstrap_returns_the_resolving_users_own_wrapped_blob():
    app, store, db, path = _build()
    try:
        wrapped = _init_alice(app, store)
        # A FRESH client from alice's tailnet IP, with NO session header at all.
        client = TestClient(app, client=(ACCOUNT_IP["alice"], 23456))
        r = client.get("/identity/bootstrap", headers=_READ_HEADERS)
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["userId"] == "alice"
        assert body["initialized"] is True
        # Matches exactly what the user uploaded (verbatim opaque fields).
        assert body["kdfSalt"] == wrapped["kdfSalt"]
        assert body["nonce"] == wrapped["nonce"]
        assert body["ciphertext"] == wrapped["ciphertext"]
        assert body["kdfOps"] == wrapped["kdfOps"]
        assert body["kdfMem"] == wrapped["kdfMem"]
        assert body["kdfAlg"] == wrapped["kdfAlg"]
    finally:
        db.close()


def test_bootstrap_initialized_false_when_no_identity_yet():
    app, store, db, path = _build()
    try:
        # alice has no identity; the route must say so (NOT 404) so the client shows
        # the first-login flow.
        client = TestClient(app, client=(ACCOUNT_IP["alice"], 23456))
        r = client.get("/identity/bootstrap", headers=_READ_HEADERS)
        assert r.status_code == 200, r.text
        body = r.json()
        assert body == {"userId": "alice", "initialized": False}
        assert "ciphertext" not in body
    finally:
        db.close()


def test_bootstrap_needs_no_verified_session():
    """The route works with a brand-new client that never ran the handshake."""
    app, store, db, path = _build()
    try:
        _init_alice(app, store)
        client = TestClient(app, client=(ACCOUNT_IP["alice"], 23456))
        # No SESSION_HEADER, no /auth/challenge — straight to bootstrap.
        r = client.get("/identity/bootstrap", headers=_READ_HEADERS)
        assert r.status_code == 200, r.text
    finally:
        db.close()


def test_bootstrap_ignores_a_client_supplied_userid():
    """The user is whois-derived; a query/body userId can NEVER select another user."""
    app, store, db, path = _build()
    try:
        _init_alice(app, store)
        # carol's IP asks for alice's blob via query param — must resolve to carol,
        # who has no identity -> initialized:false, NEVER alice's blob.
        client = TestClient(app, client=(ACCOUNT_IP["carol"], 23456))
        r = client.get(
            "/identity/bootstrap?userId=alice", headers=_READ_HEADERS
        )
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["userId"] == "carol"
        assert body.get("initialized") is False
        assert "ciphertext" not in body
    finally:
        db.close()


def test_bootstrap_never_leaks_another_users_blob():
    app, store, db, path = _build()
    try:
        alice_wrapped = _init_alice(app, store)
        # carol (a different tailnet IP) hits bootstrap; even though alice's blob
        # exists, carol gets only its own state, never alice's ciphertext.
        client = TestClient(app, client=(ACCOUNT_IP["carol"], 23456))
        r = client.get("/identity/bootstrap", headers=_READ_HEADERS)
        assert r.status_code == 200, r.text
        assert alice_wrapped["ciphertext"] not in r.text
        assert r.json()["userId"] == "carol"
    finally:
        db.close()


def test_bootstrap_rejects_loopback_lan_and_self_ips():
    app, store, db, path = _build()
    try:
        _init_alice(app, store)
        for bad_ip in ("127.0.0.1", "10.200.0.5", "172.16.0.7", "100.64.0.1"):
            client = TestClient(app, client=(bad_ip, 23456))
            r = client.get("/identity/bootstrap", headers=_READ_HEADERS)
            assert r.status_code == 401, f"{bad_ip} -> {r.status_code} {r.text}"
            assert "ciphertext" not in r.text
    finally:
        db.close()


def test_bootstrap_requires_the_origin_guard():
    app, store, db, path = _build()
    try:
        _init_alice(app, store)
        client = TestClient(app, client=(ACCOUNT_IP["alice"], 23456))
        # Cross-site Origin -> 403, no blob.
        r = client.get(
            "/identity/bootstrap",
            headers={"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site", "X-SecureChat": "1"},
        )
        assert r.status_code == 403, r.text
        assert "ciphertext" not in r.text
        # A cross-site SIMPLE request cannot set the X-SecureChat custom header; a
        # missing header is rejected too (the load-bearing cross-site signal).
        r2 = client.get(
            "/identity/bootstrap",
            headers={"Origin": EXPECTED_ORIGIN, "Sec-Fetch-Site": "same-origin"},
        )
        assert r2.status_code == 403, r2.text
        assert "ciphertext" not in r2.text
    finally:
        db.close()


def test_bootstrap_is_rate_limited_per_ip():
    app, store, db, path = build_app()  # default cap is 30/60s
    try:
        _init_alice(app, store)
        client = TestClient(app, client=(ACCOUNT_IP["alice"], 23456))
        # The first `cap` requests pass; the next is 429.
        ok = 0
        for _ in range(30):
            r = client.get("/identity/bootstrap", headers=_READ_HEADERS)
            if r.status_code == 200:
                ok += 1
        assert ok == 30
        r = client.get("/identity/bootstrap", headers=_READ_HEADERS)
        assert r.status_code == 429, r.text
        assert "ciphertext" not in r.text
    finally:
        db.close()


def test_auth_challenge_is_rate_limited_per_ip():
    """POST /auth/challenge is the OTHER pre-auth, whois-spawning route. Like its
    sibling /identity/bootstrap it is now per-IP rate limited (Codex finding) so it
    cannot be used to spawn unbounded `tailscale whois` subprocesses or accrete
    session+challenge state. The first `cap` (30) requests pass; the next is 429 — and
    each route keeps its OWN counter (this does not consume the bootstrap budget)."""
    app, store, db, path = build_app()  # default cap is 30/60s
    try:
        # No identity-init needed — /auth/challenge only resolves the IP + mints a
        # challenge. (Authenticating first would itself spend one challenge-budget hit.)
        client = TestClient(app, client=(ACCOUNT_IP["alice"], 23456))
        ok = 0
        for _ in range(30):
            r = client.post("/auth/challenge", headers=_READ_HEADERS)
            if r.status_code == 200:
                ok += 1
        assert ok == 30, f"expected 30 challenges to pass, got {ok}"
        r = client.post("/auth/challenge", headers=_READ_HEADERS)
        assert r.status_code == 429, r.text
        # The sibling bootstrap budget is independent — its first call still passes.
        rb = client.get("/identity/bootstrap", headers=_READ_HEADERS)
        assert rb.status_code == 200, rb.text
    finally:
        db.close()


def test_bootstrap_rate_limit_runs_before_the_whois_resolve():
    """The cap is applied to the TRANSPORT source IP BEFORE the whois resolve, so an
    UNKNOWN tailnet (CGNAT) IP — which would otherwise force a whois subprocess every
    request (DoS amplifier, Codex finding) — is rate-limited too, hitting 429 (not a
    perpetual 401). A whois that never runs cannot be a DoS lever."""
    calls = {"n": 0}

    def counting_whois(ip: str) -> dict:
        calls["n"] += 1
        # An unknown CGNAT IP -> a login not in the IDMAP -> resolve raises AuthError.
        return {"UserProfile": {"LoginName": "stranger@nowhere"}}

    from securechat_server.api import build_api
    from securechat_server.challenge import ChallengeStore
    from securechat_server.db import Db
    from fastapi import FastAPI
    import os
    import tempfile
    from _securechat_testkit import EXPECTED_ORIGIN, IDMAP, SELF_IPS  # type: ignore[import-not-found]

    fd, path = tempfile.mkstemp(suffix=".sqlite")
    os.close(fd)
    db = Db(path)
    db.init_schema()
    store = ChallengeStore()
    app = FastAPI()
    app.include_router(
        build_api(
            db=db,
            challenge_store=store,
            expected_origin=EXPECTED_ORIGIN,
            identity_map=IDMAP,
            whois=counting_whois,
            self_ips=SELF_IPS,
        )
    )
    try:
        # A well-formed CGNAT IP that is NOT in ACCOUNT_IP -> whois returns an
        # unknown login -> resolve fails (401) until the cap, then 429 with NO whois.
        unknown_ip = "100.99.99.99"
        client = TestClient(app, client=(unknown_ip, 23456))
        for _ in range(30):
            r = client.get("/identity/bootstrap", headers=_READ_HEADERS)
            assert r.status_code == 401, r.text  # unknown tailnet login
        whois_before_429 = calls["n"]
        r = client.get("/identity/bootstrap", headers=_READ_HEADERS)
        assert r.status_code == 429, r.text
        # The 429 request must NOT have invoked whois (rate gate runs first).
        assert calls["n"] == whois_before_429
    finally:
        db.close()
        os.unlink(path)
