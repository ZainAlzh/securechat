#!/usr/bin/env python3
"""TEST-ONLY live e2e harness for SecureChat (Phase 4.5 acceptance).

Starts the ACTUAL hardened server (`create_app`) wired to a TEMP data dir + the
FAKE tailscale whois + the seeded identity map, AND serves the ACTUAL built client
(`client/dist`) so a real browser can drive the full owner<->carol flow.

WHY this is test-only and does NOT weaken production
----------------------------------------------------
Production auth resolves identity from the connecting SOURCE IP via `tailscale
whois`, and REJECTS loopback / LAN / self IPs (identity_auth.py, spec C2). A plain
localhost browser is therefore rejected. The harness needs each browser to be
treated as a distinct seeded TAILNET peer — but the production client deliberately
sends `credentials: "omit"` (no cookies) on its API/WS calls, so a cookie cannot
identify the account on those requests. The robust seam is therefore the LISTEN
PORT:

  * ONE shared app object (so the DB + the in-memory WS push hub are shared — live
    push must cross between alice and carol), served on TWO ports in one process.
  * An OUTERMOST test-only ASGI shim maps the LOCAL PORT a connection arrived on to
    a seeded tailnet account: PORT_ALICE -> alice's tailnet IP, PORT_CAROL -> carol's.
    It rewrites `scope["client"]` to that IP. So each browser context (pointed at its
    own port) is consistently treated as one account on EVERY request (handshake
    start, re-resolution, WS upgrade) — no cookie needed.
  * The two ports are two origins; the H5 origin guard does an EXACT compare to ONE
    `expected_origin`. The shim NORMALIZES the inbound `Origin` header from the
    arrived-port origin to the canonical origin so the guard still runs FOR REAL
    (it still requires Origin present + Sec-Fetch-Site same-origin + the X-SecureChat
    custom header — only the port digits are canonicalized).

The ONLY production behavior overridden is this IP + origin-PORT normalization.
Everything else — the Ed25519 challenge handshake, envelope encrypt/decrypt,
membership, blobs, the one-use WS ticket, and live push — runs against the
unmodified app. Nothing in `securechat_server/` is changed; the production
`asgi_app`/`create_app` path uses the real `default_whois` and the real source IP.

Serving the client (PRODUCTION-FAITHFUL — through the server, B5-verified)
-------------------------------------------------------------------------
The browser client uses `window.location.origin` for BOTH its API base and (http->
ws) its WebSocket origin (client/src/main.ts), and the CSP is `connect-src 'self'`.
So per browser context, client + API share one origin (its port). The bundle is
served EXACTLY as production serves it: `create_app` is configured with
`SECURECHAT_CLIENT_DIST` pointed at the built + SIGNED release dir, so the server
itself verifies the detached Ed25519 signature + every asset hash against the pinned
public key (B5 verify-before-serve) and serves the verified bytes same-origin, with
the B6 hardening headers on the HTML + assets.

The harness no longer injects `data-user-id` / `data-has-identity` into index.html:
the client derives the account from the PRE-AUTH bootstrap probe (GET
/identity/bootstrap), which the server resolves from the source IP — and the
`_PortIdentityShim` already maps each LISTEN PORT to that account's tailnet IP. So
the SAME verified, unmodified production index.html boots as the right account per
port, with no static shim and nothing edited in the production client.

Run directly (single shared process, two ports):
  python3 server/tests/e2e_harness.py   # alice=4199 carol=4200
"""

from __future__ import annotations

import asyncio
import os
import sys
import tempfile
from pathlib import Path

# Make the server package + the testkit importable when run as a script.
_HERE = Path(__file__).resolve().parent
_SERVER_ROOT = _HERE.parent
for p in (str(_SERVER_ROOT), str(_HERE)):
    if p not in sys.path:
        sys.path.insert(0, p)

from nacl.public import PrivateKey  # noqa: E402
from nacl.signing import SigningKey  # noqa: E402
from starlette.types import Receive, Scope, Send  # noqa: E402

from securechat_server.app import create_app  # noqa: E402
from securechat_server.db import Db  # noqa: E402

# Reuse the EXACT seeded roster + fake whois the server unit tests use.
from _securechat_testkit import (  # type: ignore[import-not-found]  # noqa: E402
    ACCOUNT_IP,
    IDMAP,
    SELF_IPS,
    b64,
    compute_key_id,
    fake_whois,
)

_VAULT = _SERVER_ROOT.parent
CLIENT_DIST = (_VAULT / "client" / "dist").resolve()


def _prepare_ephemeral_signed_release(work_dir: Path) -> tuple[Path, Path]:
    """Copy `client/dist` into `work_dir/release` and sign it with an ephemeral Ed25519 keypair."""
    import shutil

    from securechat_server.release_tool import generate_release_keypair, sign_release

    rel = work_dir / "release"
    if rel.exists():
        shutil.rmtree(rel)
    shutil.copytree(CLIENT_DIST, rel)
    priv = work_dir / "e2e-signing.pem"
    pub = work_dir / "e2e-pubkey.pem"
    generate_release_keypair(priv, pub)
    sign_release(rel, priv, version="e2e", verify_pubkey_path=pub)
    return rel, pub


def _seed_identity(db: Db, user: str) -> None:
    """Seed a SELF-CONSISTENT pinned identity for `user` (real keys + a correct
    keyId) so `/contacts` returns a valid bundle. The wrapped private-keys blob is a
    dummy (this seeded account never logs in; only its PUBLIC bundle is read by a
    peer's contact list)."""
    sign_key = SigningKey.generate()
    sign_pub = b64(bytes(sign_key.verify_key))
    box_pub = b64(bytes(PrivateKey.generate().public_key))
    key_id = compute_key_id(sign_pub, box_pub)
    db.insert_identity_once(
        user,
        box_pub,
        sign_pub,
        key_id,
        b"seeded-wrapped-blob",  # opaque dummy; never unwrapped (seeded peer)
        b64(b"salt-" + user.encode()),
        2,
        268435456,
        2,
        b64(b"nonce-" + user.encode()),
    )
    db.append_key_history(user, key_id, sign_pub, status="active")


def build_e2e_app(
    *,
    canonical_origin: str,
    port_to_user: dict[int, str],
    data_dir: str,
    seed_users: tuple[str, ...] = ("bob",),
):
    """Build the wired e2e ASGI app + return (asgi, ctx, db).

    `canonical_origin` is the single origin the H5 guard compares against; the shim
    normalizes each port's origin to it. `port_to_user` maps each LISTEN port to the
    account a connection on it is treated as. `seed_users` are pre-provisioned PEER
    identities (default: bob) so the owner's contact list is non-empty before anyone
    logs in; alice + carol do a REAL first login in the browser, so they are NOT seeded.
    """
    data_root = Path(data_dir)
    data_root.mkdir(parents=True, exist_ok=True)
    db = Db(data_root / "securechat.sqlite")
    db.init_schema()
    for u in seed_users:
        _seed_identity(db, u)

    # Real hardened app, with ONLY the IP->account resolution faked (whois + idmap +
    # self_ips), exactly like the unit tests. create_app reads SECURECHAT_ORIGIN /
    # SECURECHAT_ALLOWED_HOSTS / SECURECHAT_CLIENT_DIST from the env (set in main()
    # before this call) so the canonical origin + host allowlist + the signed release
    # dir are wired into the real config. With SECURECHAT_CLIENT_DIST set, create_app
    # B5-verifies the signed release and serves it same-origin (production-faithful):
    # there is NO separate static shim — the server serves the verified bundle.
    app, ctx = create_app(
        config=None,
        db=db,
        blob_data_dir=str(data_root / "blobs"),
        identity_map=IDMAP,
        whois=fake_whois,
        self_ips=SELF_IPS,
    )

    # Outermost test-only shim: port -> account IP + Origin-port normalization.
    user_to_ip = {user: ACCOUNT_IP[user] for user in port_to_user.values()}
    asgi = _PortIdentityShim(
        app,
        port_to_ip={port: ACCOUNT_IP[user] for port, user in port_to_user.items()},
        canonical_origin=canonical_origin,
        port_origins={port: _origin_for_port(port) for port in port_to_user},
        user_to_ip=user_to_ip,
    )
    return asgi, ctx, db


def _origin_for_port(port: int) -> str:
    return f"http://127.0.0.1:{port}"


class _PortIdentityShim:
    """OUTERMOST test-only ASGI shim. The SOLE production-behavior override:

      1. rewrite `scope["client"]` to the seeded tailnet IP for the LISTEN PORT the
         connection arrived on (port -> account), so a real loopback browser is
         consistently treated as one seeded tailnet peer on every request, and
      2. normalize the inbound `Origin` header from the arrived-port origin to the
         single canonical origin the H5 guard compares against (only the port digits
         change; the guard still requires Origin + Sec-Fetch-Site + X-SecureChat).

    It also stashes the resolved account on the scope so the index route can inject
    the right `data-user-id`. A request on an unknown port is left untouched (so it
    fails the real auth gate, like production rejecting a non-tailnet IP)."""

    def __init__(
        self,
        app,
        *,
        port_to_ip: dict[int, str],
        canonical_origin: str,
        port_origins: dict[int, str],
        user_to_ip: dict[str, str],
    ) -> None:
        self.app = app
        self.port_to_ip = port_to_ip
        self.canonical_origin = canonical_origin
        # Map each per-port origin string -> canonical, for fast header rewrite.
        self.origin_rewrite = {
            origin: canonical_origin for origin in port_origins.values()
        }
        self.ip_to_user = {ip: user for user, ip in ACCOUNT_IP.items()}

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return

        server = scope.get("server")
        local_port = server[1] if server and len(server) == 2 else None
        ip = self.port_to_ip.get(local_port)
        if ip is None:
            await self.app(scope, receive, send)
            return

        scope = dict(scope)
        # 1. Force the source IP to the seeded tailnet peer for this port.
        client = scope.get("client")
        eph_port = client[1] if client and len(client) == 2 else 12345
        scope["client"] = (ip, eph_port)
        scope["sc_test_user"] = self.ip_to_user.get(ip, "me")

        # 2. Normalize the Origin header (and any ws origin) to the canonical origin
        #    so the EXACT-match origin guard runs for real across both ports.
        new_headers = []
        for name, value in scope.get("headers", []):
            if name == b"origin":
                try:
                    origin = value.decode("latin-1")
                except Exception:
                    origin = ""
                canonical = self.origin_rewrite.get(origin)
                if canonical is not None:
                    value = canonical.encode("latin-1")
            new_headers.append((name, value))
        scope["headers"] = new_headers

        await self.app(scope, receive, send)


def main() -> int:
    alice_port = int(os.environ.get("SC_E2E_PORT_ALICE", "4199"))
    carol_port = int(os.environ.get("SC_E2E_PORT_CAROL", "4200"))
    bob_port = int(os.environ.get("SC_E2E_PORT_BOB", "4202"))
    canonical_origin = _origin_for_port(alice_port)  # all ports normalize to this

    os.environ["SECURECHAT_ORIGIN"] = canonical_origin
    os.environ.setdefault("SECURECHAT_ALLOWED_HOSTS", "127.0.0.1,localhost")

    data_dir = os.environ.get("SECURECHAT_E2E_DATA_DIR") or tempfile.mkdtemp(
        prefix="securechat-e2e-"
    )
    if not CLIENT_DIST.is_dir():
        print(
            f"e2e_harness: client/dist not found at {CLIENT_DIST} — run `vite build` first",
            file=sys.stderr,
        )
        return 2

    rel_dir, pub_path = _prepare_ephemeral_signed_release(Path(data_dir))
    os.environ["SECURECHAT_CLIENT_DIST"] = str(rel_dir)
    os.environ["SECURECHAT_RELEASE_PUBKEY"] = str(pub_path)

    port_to_user = {alice_port: "alice", carol_port: "carol", bob_port: "bob"}
    asgi, _ctx, _db = build_e2e_app(
        canonical_origin=canonical_origin,
        port_to_user=port_to_user,
        data_dir=data_dir,
        seed_users=(),
    )

    import uvicorn

    print(
        f"e2e_harness: alice=http://127.0.0.1:{alice_port}  carol=http://127.0.0.1:{carol_port}  "
        f"bob=http://127.0.0.1:{bob_port}  "
        f"(canonical_origin={canonical_origin}, data_dir={data_dir})",
        flush=True,
    )

    async def _serve() -> None:
        # One shared app object (shared DB + WS hub) served on every port, so live
        # push crosses between the browser contexts.
        servers = [
            uvicorn.Server(
                uvicorn.Config(asgi, host="127.0.0.1", port=p, log_level="warning")
            )
            for p in port_to_user
        ]
        await asyncio.gather(*(s.serve() for s in servers))

    asyncio.run(_serve())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
