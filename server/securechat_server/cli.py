"""Operator CLI for out-of-band SecureChat maintenance tasks.

Commands:
  - gen-release-key  Generate an Ed25519 keypair for signing client bundles.
  - sign-release     Hash and Ed25519-sign a built `client/dist` directory.
  - verify-release   Verify a signed `client/dist` directory against a pinned pubkey.
  - confirm-key      Promote a pending key rotation out-of-band after verification.
  - gc-blobs         Delete unreferenced draft blobs older than the configured TTL.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .blobs import BlobRetentionPolicy, BlobStore, gc_unreferenced_blobs
from .config import DEFAULT_UNREFERENCED_TTL_S
from .db import Db
from .release import verify_release
from .release_tool import generate_release_keypair, sign_release


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="securechat-admin")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_gen = sub.add_parser("gen-release-key", help="Generate Ed25519 release signing keypair")
    p_gen.add_argument("--priv", required=True, type=Path, help="Output path for private key PEM (0600)")
    p_gen.add_argument("--pub", required=True, type=Path, help="Output path for pinned public key PEM")

    p_sign = sub.add_parser("sign-release", help="Hash and sign a built client release directory")
    p_sign.add_argument("--dist", required=True, type=Path, help="Path to client/dist")
    p_sign.add_argument("--key", required=True, type=Path, help="Path to Ed25519 private signing key PEM")
    p_sign.add_argument("--version", default="dev", help="Version label embedded in release-manifest.json")
    p_sign.add_argument("--pubkey", type=Path, default=None, help="Optional pinned public key PEM to self-verify")

    p_ver = sub.add_parser("verify-release", help="Verify a signed client release directory")
    p_ver.add_argument("--dist", required=True, type=Path, help="Path to client/dist")
    p_ver.add_argument("--pubkey", required=True, type=Path, help="Path to pinned Ed25519 public key PEM")

    p_conf = sub.add_parser("confirm-key", help="Confirm a pending key rotation out of band")
    p_conf.add_argument("--db", required=True, type=Path, help="Path to securechat.sqlite")
    p_conf.add_argument("--user", required=True, help="Account userId")
    p_conf.add_argument("--key-id", required=True, help="Pending keyId to promote")

    p_gc = sub.add_parser("gc-blobs", help="Garbage-collect expired unreferenced draft blobs")
    p_gc.add_argument("--db", required=True, type=Path, help="Path to securechat.sqlite")
    p_gc.add_argument("--blobs-dir", required=True, type=Path, help="Path to opaque blobs directory")
    p_gc.add_argument("--ttl-seconds", type=int, default=DEFAULT_UNREFERENCED_TTL_S)

    args = ap.parse_args(argv)

    if args.cmd == "gen-release-key":
        priv, pub = generate_release_keypair(args.priv, args.pub)
        print(json.dumps({"privateKey": str(priv), "publicKey": str(pub)}))
        return 0

    if args.cmd == "sign-release":
        manifest = sign_release(args.dist, args.key, version=args.version, verify_pubkey_path=args.pubkey)
        print(json.dumps({"version": manifest["version"], "release_hash": manifest["release_hash"], "files": len(manifest["files"])}))
        return 0

    if args.cmd == "verify-release":
        rel = verify_release(args.dist, args.pubkey)
        print(json.dumps({"version": rel.version, "release_hash": rel.release_hash, "files": len(rel.assets)}))
        return 0

    if args.cmd == "confirm-key":
        with Db(str(args.db)) as db:
            db.init_schema()
            db.confirm_key(args.user, args.key_id)
        print(json.dumps({"confirmed": True, "userId": args.user, "keyId": args.key_id}))
        return 0

    if args.cmd == "gc-blobs":
        store = BlobStore(str(args.blobs_dir))
        policy = BlobRetentionPolicy(unreferenced_ttl_s=args.ttl_seconds)
        with Db(str(args.db)) as db:
            db.init_schema()
            deleted = gc_unreferenced_blobs(db=db, blob_store=store, policy=policy)
        print(json.dumps({"deleted": deleted}))
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
