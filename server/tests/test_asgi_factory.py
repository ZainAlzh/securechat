# server/tests/test_asgi_factory.py
"""Tests for the zero-arg ASGI factory `securechat_server.app.asgi_app`.

The systemd unit runs `uvicorn --factory securechat_server.app:asgi_app`, which
requires a callable returning ONLY the FastAPI app (not the `(FastAPI, AppContext)`
tuple `create_app()` returns). These tests prove the additive `asgi_app()` wrapper:

  * returns a plain FastAPI instance (what uvicorn --factory needs),
  * has the spec §7 routes mounted (it really is the assembled app), and
  * still carries the full B6 hardening headers on a response.

It builds from the environment (load_config()) into an isolated temp data dir, so it
exercises the SAME production-driven construction path the deploy unit uses, without
touching create_app's signature.
"""

from __future__ import annotations

import os
import tempfile

from fastapi import FastAPI
from fastapi.testclient import TestClient

from securechat_server.app import CSP_VALUE, SECURITY_HEADERS, asgi_app


def _env_for(data_dir: str, monkeypatch) -> None:
    """Point the env at an isolated data dir + a concrete (non-wildcard) origin so
    load_config() + the real on-disk Db build cleanly without writing into ./data."""
    monkeypatch.setenv("SECURECHAT_DATA_DIR", data_dir)
    monkeypatch.setenv("SECURECHAT_ORIGIN", "https://securechat.example.ts.net")
    monkeypatch.delenv("SECURECHAT_IDENTITY_MAP", raising=False)


def test_asgi_app_returns_a_bare_fastapi_app(monkeypatch):
    """`asgi_app()` returns ONLY a FastAPI instance — exactly what `--factory` needs
    (create_app returns a tuple uvicorn cannot use)."""
    with tempfile.TemporaryDirectory() as data_dir:
        _env_for(data_dir, monkeypatch)
        app = asgi_app()
        assert isinstance(app, FastAPI)
        # Not a tuple (the create_app shape uvicorn --factory rejects).
        assert not isinstance(app, tuple)


def _route_paths(app: FastAPI) -> set[str]:
    """Collect mounted route paths across FastAPI versions (both direct Route
    entries and FastAPI >= 0.169 `_IncludedRouter` wrappers)."""
    paths: set[str] = set()

    def _walk(routes, prefix: str = "") -> None:
        for r in routes:
            orig = getattr(r, "original_router", None)
            if orig is not None:
                ctx = getattr(r, "include_context", None)
                sub_prefix = prefix + (getattr(ctx, "prefix", "") or "")
                _walk(orig.routes, sub_prefix)
                continue
            p = getattr(r, "path", None)
            if isinstance(p, str):
                paths.add(prefix + p)

    _walk(app.router.routes)
    return paths


def test_asgi_app_has_routes_mounted(monkeypatch):
    """The assembled app has the spec §7 routes — proof asgi_app wired the real app,
    not an empty FastAPI()."""
    with tempfile.TemporaryDirectory() as data_dir:
        _env_for(data_dir, monkeypatch)
        app = asgi_app()
        paths = _route_paths(app)
        for expected in (
            "/auth/challenge",
            "/auth/verify",
            "/me",
            "/identity/init",
            "/contacts",
            "/conversations/{conv_id}/messages",
            "/ws/ticket",
            "/blobs",
            "/ws",
        ):
            assert expected in paths, f"missing route {expected}: {sorted(paths)}"


def test_asgi_app_carries_hardening_headers(monkeypatch):
    """A response from the asgi_app app carries the full B6 security-header set
    (the hardening middleware is wired). We hit an unauthenticated route so no
    handshake is needed; the headers ride on EVERY response (incl. a 4xx)."""
    with tempfile.TemporaryDirectory() as data_dir:
        _env_for(data_dir, monkeypatch)
        app = asgi_app()
        client = TestClient(app)
        # /me requires auth -> 401, but the hardening middleware adds the headers to
        # every response, so this is a clean way to assert them without a handshake.
        resp = client.get("/me")
        assert resp.headers.get("Content-Security-Policy") == CSP_VALUE
        for name, value in SECURITY_HEADERS.items():
            assert resp.headers.get(name) == value


def test_asgi_app_docs_disabled(monkeypatch):
    """Interactive docs/schema endpoints stay 404 (B11) through the factory path."""
    with tempfile.TemporaryDirectory() as data_dir:
        _env_for(data_dir, monkeypatch)
        app = asgi_app()
        client = TestClient(app)
        # Send an allowed Host (the configured origin's host) so TrustedHost does not
        # short-circuit with 400 before the (absent) docs route would 404.
        host_headers = {"Host": "securechat.example.ts.net"}
        for path in ("/docs", "/redoc", "/openapi.json"):
            assert client.get(path, headers=host_headers).status_code == 404
