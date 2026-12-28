# server/tests/test_origin_guard.py
"""Tests for the Origin / Fetch-Metadata guard (Task 2.4, spec H5 / amendment B4).

Spec H5: source-identity auth (Tasks 2.2/2.3) does NOT stop a hostile web page in
a tailnet peer's already-authenticated browser from triggering state-changing
calls (CSRF). The guard rejects any write or WS handshake that is not provably
same-origin: it requires

  * an `Origin` header that exactly equals the server's own expected origin,
  * `Sec-Fetch-Site` in {same-origin, none} (a cross-site request is refused),
  * a custom `X-SecureChat: 1` header that a cross-origin <form>/<img> cannot set
    without triggering a (refused) CORS preflight.

Plain GET reads are unaffected. The guard is framework-agnostic at its core
(`check_origin`) so both the REST layer (Task 2.5) and the WS handshake
(Task 2.7) can call it, and is also exposed as a FastAPI dependency factory
(`make_origin_guard`) for the REST routes.
"""

import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from securechat_server.origin_guard import (
    OriginError,
    check_origin,
    make_origin_guard,
)

EXPECTED = "https://securechat.tailnet.ts.net"


# --------------------------------------------------------------------------- #
# Framework-agnostic core: check_origin(...)                                   #
# --------------------------------------------------------------------------- #
def test_write_same_origin_passes():
    # POST, correct Origin, Sec-Fetch-Site: same-origin, custom header present.
    check_origin(
        method="POST",
        expected_origin=EXPECTED,
        origin=EXPECTED,
        sec_fetch_site="same-origin",
        x_securechat="1",
    )  # must not raise


def test_write_sec_fetch_none_passes():
    # `none` (user-initiated navigation / direct fetch) is allowed with the
    # correct Origin + custom header.
    check_origin(
        method="POST",
        expected_origin=EXPECTED,
        origin=EXPECTED,
        sec_fetch_site="none",
        x_securechat="1",
    )  # must not raise


def test_write_cross_site_rejected():
    with pytest.raises(OriginError):
        check_origin(
            method="POST",
            expected_origin=EXPECTED,
            origin=EXPECTED,
            sec_fetch_site="cross-site",
            x_securechat="1",
        )


def test_write_same_site_rejected():
    # `same-site` (a sibling subdomain) is NOT same-origin — refuse it.
    with pytest.raises(OriginError):
        check_origin(
            method="POST",
            expected_origin=EXPECTED,
            origin=EXPECTED,
            sec_fetch_site="same-site",
            x_securechat="1",
        )


def test_write_foreign_origin_rejected():
    with pytest.raises(OriginError):
        check_origin(
            method="POST",
            expected_origin=EXPECTED,
            origin="https://evil.example.com",
            sec_fetch_site="same-origin",
            x_securechat="1",
        )


def test_write_missing_origin_rejected():
    with pytest.raises(OriginError):
        check_origin(
            method="POST",
            expected_origin=EXPECTED,
            origin=None,
            sec_fetch_site="same-origin",
            x_securechat="1",
        )


def test_write_missing_custom_header_rejected():
    with pytest.raises(OriginError):
        check_origin(
            method="POST",
            expected_origin=EXPECTED,
            origin=EXPECTED,
            sec_fetch_site="same-origin",
            x_securechat=None,
        )


def test_write_wrong_custom_header_value_rejected():
    with pytest.raises(OriginError):
        check_origin(
            method="POST",
            expected_origin=EXPECTED,
            origin=EXPECTED,
            sec_fetch_site="same-origin",
            x_securechat="0",
        )


def test_write_missing_sec_fetch_site_rejected():
    # A modern browser always sends Sec-Fetch-Site on a real request; absence is
    # treated as untrusted on a write.
    with pytest.raises(OriginError):
        check_origin(
            method="POST",
            expected_origin=EXPECTED,
            origin=EXPECTED,
            sec_fetch_site=None,
            x_securechat="1",
        )


# --------------------------------------------------------------------------- #
# WS-path relaxations (require_custom_header / require_sec_fetch_site)          #
# The native-browser WebSocket cannot send the X-SecureChat custom header, and  #
# (empirically) Chrome does not always send Sec-Fetch-Site on the WS upgrade.   #
# The WS path therefore relaxes those two REQUIREMENTS — but NEVER the exact    #
# Origin match, and a PRESENT cross-site Sec-Fetch-Site is still rejected.      #
# --------------------------------------------------------------------------- #
def test_ws_relaxed_missing_sec_fetch_site_and_custom_header_passes():
    # The exact-Origin match is the only relaxed-path same-origin signal needed;
    # a missing Sec-Fetch-Site + missing custom header is accepted when relaxed.
    check_origin(
        method="POST",
        expected_origin=EXPECTED,
        origin=EXPECTED,
        sec_fetch_site=None,
        x_securechat=None,
        require_custom_header=False,
        require_sec_fetch_site=False,
    )


def test_ws_relaxed_still_requires_exact_origin():
    # Even with both relaxations, a foreign Origin is still rejected — the exact
    # Origin match is the load-bearing cross-site signal and is never relaxed.
    with pytest.raises(OriginError):
        check_origin(
            method="POST",
            expected_origin=EXPECTED,
            origin="https://evil.example.com",
            sec_fetch_site=None,
            x_securechat=None,
            require_custom_header=False,
            require_sec_fetch_site=False,
        )
    # A missing Origin is likewise rejected on the relaxed path.
    with pytest.raises(OriginError):
        check_origin(
            method="POST",
            expected_origin=EXPECTED,
            origin=None,
            sec_fetch_site=None,
            x_securechat=None,
            require_custom_header=False,
            require_sec_fetch_site=False,
        )


def test_ws_relaxed_present_cross_site_sec_fetch_still_rejected():
    # Relaxing the REQUIREMENT does not downgrade a PRESENT signal: a Sec-Fetch-Site
    # the browser DID send must still be first-party (cross-site/same-site rejected).
    for bad in ("cross-site", "same-site"):
        with pytest.raises(OriginError):
            check_origin(
                method="POST",
                expected_origin=EXPECTED,
                origin=EXPECTED,
                sec_fetch_site=bad,
                x_securechat=None,
                require_custom_header=False,
                require_sec_fetch_site=False,
            )


@pytest.mark.parametrize("method", ["PUT", "PATCH", "DELETE"])
def test_other_write_methods_guarded(method):
    # Non-GET/HEAD/OPTIONS verbs are all treated as state-changing.
    with pytest.raises(OriginError):
        check_origin(
            method=method,
            expected_origin=EXPECTED,
            origin="https://evil.example.com",
            sec_fetch_site="same-origin",
            x_securechat="1",
        )
    # ...and pass when fully same-origin.
    check_origin(
        method=method,
        expected_origin=EXPECTED,
        origin=EXPECTED,
        sec_fetch_site="same-origin",
        x_securechat="1",
    )


@pytest.mark.parametrize("method", ["GET", "HEAD", "OPTIONS", "get", "head"])
def test_safe_reads_unaffected(method):
    # GET/HEAD/OPTIONS are safe reads: no Origin / Sec-Fetch / custom header
    # required. Even a foreign Origin on a GET is fine (it can read nothing it is
    # not a member of — membership is enforced separately in Task 2.5).
    check_origin(
        method=method,
        expected_origin=EXPECTED,
        origin="https://evil.example.com",
        sec_fetch_site="cross-site",
        x_securechat=None,
    )  # must not raise


def test_method_is_case_insensitive():
    # Lowercase write verbs are still guarded.
    with pytest.raises(OriginError):
        check_origin(
            method="post",
            expected_origin=EXPECTED,
            origin="https://evil.example.com",
            sec_fetch_site="same-origin",
            x_securechat="1",
        )


def test_origin_compare_is_exact_not_prefix():
    # A foreign origin that merely starts with the expected origin must fail.
    with pytest.raises(OriginError):
        check_origin(
            method="POST",
            expected_origin=EXPECTED,
            origin=EXPECTED + ".evil.com",
            sec_fetch_site="same-origin",
            x_securechat="1",
        )


# --------------------------------------------------------------------------- #
# FastAPI dependency factory: make_origin_guard(expected_origin)              #
# --------------------------------------------------------------------------- #
def _app(expected_origin: str = EXPECTED) -> FastAPI:
    app = FastAPI()
    guard = make_origin_guard(expected_origin)

    @app.get("/read")
    def read():
        return {"ok": True}

    @app.post("/write", dependencies=[Depends(guard)])
    def write():
        return {"ok": True}

    return app


def test_dependency_blocks_cross_site_write():
    client = TestClient(_app())
    r = client.post(
        "/write",
        headers={
            "Origin": EXPECTED,
            "Sec-Fetch-Site": "cross-site",
            "X-SecureChat": "1",
        },
    )
    assert r.status_code == 403


def test_dependency_blocks_foreign_origin_write():
    client = TestClient(_app())
    r = client.post(
        "/write",
        headers={
            "Origin": "https://evil.example.com",
            "Sec-Fetch-Site": "same-origin",
            "X-SecureChat": "1",
        },
    )
    assert r.status_code == 403


def test_dependency_blocks_missing_custom_header_write():
    client = TestClient(_app())
    r = client.post(
        "/write",
        headers={"Origin": EXPECTED, "Sec-Fetch-Site": "same-origin"},
    )
    assert r.status_code == 403


def test_dependency_allows_same_origin_write():
    client = TestClient(_app())
    r = client.post(
        "/write",
        headers={
            "Origin": EXPECTED,
            "Sec-Fetch-Site": "same-origin",
            "X-SecureChat": "1",
        },
    )
    assert r.status_code == 200
    assert r.json() == {"ok": True}


def test_dependency_allows_sec_fetch_none_write():
    client = TestClient(_app())
    r = client.post(
        "/write",
        headers={
            "Origin": EXPECTED,
            "Sec-Fetch-Site": "none",
            "X-SecureChat": "1",
        },
    )
    assert r.status_code == 200


def test_dependency_get_unaffected():
    client = TestClient(_app())
    # No CSRF headers at all on a GET read.
    r = client.get("/read")
    assert r.status_code == 200
    assert r.json() == {"ok": True}


def test_dependency_get_unaffected_even_cross_site():
    client = TestClient(_app())
    r = client.get(
        "/read",
        headers={"Origin": "https://evil.example.com", "Sec-Fetch-Site": "cross-site"},
    )
    assert r.status_code == 200


def test_dependency_403_body_is_generic():
    # The rejection must not leak which check failed.
    client = TestClient(_app())
    r = client.post(
        "/write",
        headers={
            "Origin": "https://evil.example.com",
            "Sec-Fetch-Site": "cross-site",
        },
    )
    assert r.status_code == 403
    # No echo of the offending origin / header internals.
    assert "evil.example.com" not in r.text


# --------------------------------------------------------------------------- #
# Config wiring: the guard's expected origin comes from config (Task 2.4)      #
# --------------------------------------------------------------------------- #
def test_config_provides_expected_origin_default():
    from securechat_server.config import load_config

    cfg = load_config({"SECURECHAT_PORT": "8787"})
    assert cfg.expected_origin == "http://localhost:8787"


def test_config_expected_origin_overridable():
    from securechat_server.config import load_config

    cfg = load_config({"SECURECHAT_ORIGIN": EXPECTED})
    assert cfg.expected_origin == EXPECTED


def test_guard_built_from_config_origin():
    # End-to-end: build the dependency from a config value and confirm it gates.
    from securechat_server.config import load_config

    cfg = load_config({"SECURECHAT_ORIGIN": EXPECTED})
    client = TestClient(_app(cfg.expected_origin))
    ok = client.post(
        "/write",
        headers={
            "Origin": cfg.expected_origin,
            "Sec-Fetch-Site": "same-origin",
            "X-SecureChat": "1",
        },
    )
    assert ok.status_code == 200
    bad = client.post(
        "/write",
        headers={
            "Origin": "https://evil.example.com",
            "Sec-Fetch-Site": "same-origin",
            "X-SecureChat": "1",
        },
    )
    assert bad.status_code == 403
