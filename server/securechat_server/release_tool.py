"""Portable Ed25519 release signing and key generation for SecureChat.

Produces `release-manifest.json` and detached Ed25519 `release-manifest.json.sig`
in the exact canonical format verified by `securechat_server.release.verify_release`,
using pure Python + `cryptography` so signing and verification work identically on
Linux and macOS without GNU-only coreutils (`find -printf`, `stat -c`, `sha256sum`).
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
    load_pem_private_key,
)

from .release import MANIFEST_NAME, SIGNATURE_NAME, verify_release

__all__ = ["generate_release_keypair", "sign_release"]


def generate_release_keypair(priv_path: Path, pub_path: Path) -> tuple[Path, Path]:
    """Generate an Ed25519 release-signing keypair as PKCS8 + SubjectPublicKeyInfo PEM."""
    priv = Ed25519PrivateKey.generate()
    priv_pem = priv.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    pub_pem = priv.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    priv_path = Path(priv_path)
    pub_path = Path(pub_path)
    priv_path.parent.mkdir(parents=True, exist_ok=True)
    pub_path.parent.mkdir(parents=True, exist_ok=True)
    priv_path.write_bytes(priv_pem)
    os.chmod(priv_path, 0o600)
    pub_path.write_bytes(pub_pem)
    return priv_path, pub_path


def sign_release(
    dist_dir: Path,
    signing_key_path: Path,
    *,
    version: str = "dev",
    verify_pubkey_path: Path | None = None,
) -> dict:
    """Hash every regular file in `dist_dir`, write `release-manifest.json`, and sign it."""
    dist_dir = Path(dist_dir)
    if not dist_dir.is_dir():
        raise FileNotFoundError(f"release directory does not exist: {dist_dir}")

    key = load_pem_private_key(Path(signing_key_path).read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("signing key must be an Ed25519 private key")

    excluded = {MANIFEST_NAME, SIGNATURE_NAME}
    relpaths: list[str] = []
    for root, dirs, files in os.walk(dist_dir, followlinks=False):
        root_path = Path(root)
        for d in dirs:
            if stat.S_ISLNK((root_path / d).lstat().st_mode):
                raise ValueError(f"symlink directory refused in release dir: {root_path / d}")
        for name in files:
            fpath = root_path / name
            rel = fpath.relative_to(dist_dir).as_posix()
            if rel in excluded:
                continue
            st = fpath.lstat()
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"non-regular file refused in release dir: {rel}")
            relpaths.append(rel)

    relpaths.sort()
    if "index.html" not in relpaths:
        raise ValueError("release dir must contain index.html")

    file_entries: dict[str, dict[str, object]] = {}
    canon_lines: list[str] = []
    for rel in relpaths:
        fpath = dist_dir / rel
        data = fpath.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        file_entries[rel] = {"sha256": digest, "bytes": len(data)}
        canon_lines.append(f"{digest}  {rel}")

    release_hash = hashlib.sha256(("\n".join(canon_lines) + "\n").encode("utf-8")).hexdigest()
    manifest = {
        "version": version,
        "built_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "release_hash": release_hash,
        "files": file_entries,
    }
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    signature = key.sign(manifest_bytes)

    (dist_dir / MANIFEST_NAME).write_bytes(manifest_bytes)
    (dist_dir / SIGNATURE_NAME).write_bytes(signature)

    if verify_pubkey_path is not None:
        verify_release(dist_dir, Path(verify_pubkey_path))
    return manifest
