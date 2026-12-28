# server/tests/test_config.py
"""C2 self-IP derivation (spec §15·C2): the server must reject a request whose SOURCE
IP is the server's OWN tailnet address — otherwise a process ON the box hitting the app
at the server's own tailnet IP would `tailscale whois`-resolve to the OWNER identity.

`load_config()` derives the self-IP set from the IP-valued `allowed_hosts` (the addresses
the service is reached at = its own) plus an explicit SECURECHAT_SELF_IPS override, and
`create_app()` falls back to it when no explicit `self_ips` is passed (the production
`asgi_app()` path, which previously left it empty — the gap this closes).
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from fastapi.testclient import TestClient
from _securechat_testkit import (  # type: ignore[import-not-found]
    ACCOUNT_IP,
    EXPECTED_ORIGIN,
    IDMAP,
    fake_whois,
)
from securechat_server.app import create_app
from securechat_server.config import Config, load_config
from securechat_server.db import Db


def test_load_config_derives_self_ips_from_ip_allowed_hosts():
    cfg = load_config(
        environ={
            "SECURECHAT_ORIGIN": "http://100.64.0.10:8787",
            "SECURECHAT_ALLOWED_HOSTS": "100.64.0.10",
        }
    )
    assert "100.64.0.10" in cfg.self_ips


def test_load_config_keeps_explicit_ip_and_ip_allowed_host_drops_hostname():
    cfg = load_config(
        environ={
            "SECURECHAT_ORIGIN": "http://host.example:8787",
            "SECURECHAT_ALLOWED_HOSTS": "host.example,100.64.0.20",  # hostname dropped, IP kept
            "SECURECHAT_SELF_IPS": "100.64.0.30, , 100.64.0.31",     # blanks ignored, valid IPs kept
        }
    )
    assert "100.64.0.20" in cfg.self_ips        # IP-valued allowed_host
    assert "100.64.0.30" in cfg.self_ips        # explicit override
    assert "100.64.0.31" in cfg.self_ips        # explicit override
    assert "host.example" not in cfg.self_ips   # a hostname is not an IP (filtered)


def test_load_config_raises_on_malformed_explicit_self_ip():
    """A typo in the explicit SECURECHAT_SELF_IPS security knob must FAIL LOUD, never be
    silently dropped (which could disable the C2 guard if allowed_hosts is hostname-only)."""
    import pytest

    with pytest.raises(ValueError, match="non-IP"):
        load_config(
            environ={
                "SECURECHAT_ORIGIN": "http://host.example:8787",
                "SECURECHAT_ALLOWED_HOSTS": "host.example",
                "SECURECHAT_SELF_IPS": "100.64.0.30, not-an-ip",
            }
        )


def test_load_config_self_ips_omits_hostnames():
    cfg = load_config(environ={"SECURECHAT_ORIGIN": "http://localhost:8787"})
    # The default allowed_hosts is (localhost, 127.0.0.1): the hostname 'localhost' is
    # NOT an IP so it is not in self_ips (127.0.0.1 may be, harmlessly — loopback is
    # rejected unconditionally regardless).
    assert "localhost" not in cfg.self_ips


def test_create_app_rejects_its_own_derived_self_ip_end_to_end():
    """Production wiring: create_app() with NO explicit self_ips falls back to the
    config-derived set, so a request FROM an IP that is one of the server's own
    addresses is rejected even though whois WOULD resolve it to a valid account
    (without this fix the same request returned 200 — the closed C2 gap)."""
    self_ip = ACCOUNT_IP["alice"]  # a CGNAT IP fake_whois resolves to a valid account
    fd, path = tempfile.mkstemp(suffix=".sqlite")
    os.close(fd)
    db = Db(path)
    db.init_schema()
    try:
        cfg = Config(
            data_dir=Path(tempfile.gettempdir()),
            port=8787,
            identity_map_path=None,
            expected_origin=EXPECTED_ORIGIN,
            # 'testserver' satisfies TrustedHostMiddleware for the TestClient's default
            # Host; the IP becomes a derived self-IP.
            allowed_hosts=("testserver", self_ip),
            self_ips=(self_ip,),  # exactly what load_config would derive from the above
        )
        # NOTE: self_ips is intentionally NOT passed to create_app — it must fall back
        # to config.self_ips (the production asgi_app path).
        app, _ctx = create_app(config=cfg, db=db, identity_map=IDMAP, whois=fake_whois)
        client = TestClient(app, client=(self_ip, 23456))
        r = client.get(
            "/identity/bootstrap",
            headers={
                "Origin": EXPECTED_ORIGIN,
                "Sec-Fetch-Site": "same-origin",
                "X-SecureChat": "1",
            },
        )
        assert r.status_code in (401, 403), (
            f"the server's own self-IP must be rejected, got {r.status_code}: {r.text}"
        )
        assert "ciphertext" not in r.text  # never leak a wrapped blob to the self-IP
    finally:
        db.close()
        os.unlink(path)
