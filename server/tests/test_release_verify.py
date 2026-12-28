# server/tests/test_release_verify.py
"""Key-INDEPENDENT unit tests for the B5 verify-before-serve control (release.py).

WHY THIS FILE EXISTS: the HTTP-integration coverage in test_static_serve.py /
test_e2e_http.py needs a real `vite`-built, owner-signed `client/dist`, so on a
box without the off-repo owner signing key those suites `pytest.skip(...)` — and a
skip reads GREEN. Verify-before-serve is load-bearing (a tampered client bundle =
full plaintext compromise, spec C1), so the control itself must be exercised on
EVERY box / CI run, key or no key.

These tests therefore generate a THROWAWAY Ed25519 keypair in-process, build a tiny
synthetic signed release in a tmp dir (matching deploy/build_release.sh's manifest
format exactly), and drive `verify_release()` directly. They never skip and never
touch the committed dist or the owner key — so the signature / per-asset-hash /
no-unlisted / no-symlink / overall-hash / missing-index checks are always proven.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from securechat_server.release import (
    MANIFEST_NAME,
    SIGNATURE_NAME,
    ReleaseVerificationError,
    verify_release,
)

# A minimal, realistic release: an entry document + one hash-named asset.
_VALID_FILES: dict[str, bytes] = {
    "index.html": b"<!doctype html><html><body><div id=app></div></body></html>",
    "assets/app.Ds9f0a1b.js": b"export const ready=1;\n",
}


def _write_pubkey(priv: Ed25519PrivateKey, path: Path) -> None:
    """Write the matching SubjectPublicKeyInfo PEM that release.py pins + loads."""
    path.write_bytes(
        priv.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    )


def _release_hash(files: dict[str, bytes]) -> str:
    """Overall release hash exactly as build_release.sh / release.py compute it:
    sha256 over the LC_ALL=C-sorted `"<sha256>  <relpath>"` lines + trailing NL."""
    lines = [
        f"{hashlib.sha256(files[rel]).hexdigest()}  {rel}" for rel in sorted(files)
    ]
    return hashlib.sha256(("\n".join(lines) + "\n").encode("utf-8")).hexdigest()


def _build_signed_release(
    dist: Path,
    priv: Ed25519PrivateKey,
    files: dict[str, bytes] = _VALID_FILES,
) -> Path:
    """Materialize `files` under `dist`, then write a manifest + detached signature
    over the EXACT manifest bytes (the trust anchor) signed by `priv`."""
    for rel, data in files.items():
        p = dist / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    manifest = {
        "version": "test-fixture",
        "files": {rel: {"sha256": hashlib.sha256(data).hexdigest()} for rel, data in files.items()},
        "release_hash": _release_hash(files),
    }
    manifest_bytes = json.dumps(manifest, sort_keys=True).encode("utf-8")
    (dist / MANIFEST_NAME).write_bytes(manifest_bytes)
    # cryptography Ed25519 sign + pynacl verify are both RFC-8032 Ed25519 → interop.
    (dist / SIGNATURE_NAME).write_bytes(priv.sign(manifest_bytes))
    return dist


@pytest.fixture()
def signed(tmp_path: Path):
    """A freshly-signed valid release dir + its matching pinned pubkey path."""
    priv = Ed25519PrivateKey.generate()
    pub = tmp_path / "release-pubkey.pem"
    _write_pubkey(priv, pub)
    dist = _build_signed_release(tmp_path / "release", priv)
    return priv, pub, dist


def test_valid_release_verifies_and_loads_to_memory(signed):
    _priv, pub, dist = signed
    vr = verify_release(dist, pub)
    assert vr.index_html == _VALID_FILES["index.html"]
    assert vr.has("assets/app.Ds9f0a1b.js")
    assert vr.get("assets/app.Ds9f0a1b.js") == _VALID_FILES["assets/app.Ds9f0a1b.js"]


def test_tampered_asset_byte_is_refused(signed):
    """One flipped byte in a signed asset → hash mismatch → refuse (the core C1 guarantee)."""
    _priv, pub, dist = signed
    asset = dist / "assets/app.Ds9f0a1b.js"
    asset.write_bytes(asset.read_bytes() + b"// injected")
    with pytest.raises(ReleaseVerificationError):
        verify_release(dist, pub)


def test_tampered_manifest_after_signing_is_refused(signed):
    """Editing the manifest without re-signing breaks the signature → refuse."""
    _priv, pub, dist = signed
    manifest = dist / MANIFEST_NAME
    doc = json.loads(manifest.read_bytes())
    doc["files"]["assets/evil.js"] = {"sha256": "0" * 64}
    manifest.write_bytes(json.dumps(doc, sort_keys=True).encode("utf-8"))
    with pytest.raises(ReleaseVerificationError):
        verify_release(dist, pub)


def test_signature_by_a_different_key_is_refused(tmp_path: Path):
    """A manifest signed by some OTHER key must not verify against the pinned key
    (a malicious server cannot swap in its own signed bundle)."""
    pinned_priv = Ed25519PrivateKey.generate()
    attacker_priv = Ed25519PrivateKey.generate()
    pub = tmp_path / "release-pubkey.pem"
    _write_pubkey(pinned_priv, pub)  # pin the HONEST key
    dist = _build_signed_release(tmp_path / "release", attacker_priv)  # sign with attacker key
    with pytest.raises(ReleaseVerificationError):
        verify_release(dist, pub)


def test_unlisted_file_on_disk_is_refused(signed):
    """A served file not in the signed manifest (smuggled asset) → refuse."""
    _priv, pub, dist = signed
    (dist / "assets" / "smuggled.js").write_bytes(b"alert(1)")
    with pytest.raises(ReleaseVerificationError):
        verify_release(dist, pub)


def test_missing_signature_is_refused(signed):
    _priv, pub, dist = signed
    (dist / SIGNATURE_NAME).unlink()
    with pytest.raises(ReleaseVerificationError):
        verify_release(dist, pub)


def test_symlinked_asset_is_refused(tmp_path: Path):
    """A symlink in the release dir (invisible to a naive -type f walk, followable by
    a static server) must make the whole release refuse to load."""
    priv = Ed25519PrivateKey.generate()
    pub = tmp_path / "release-pubkey.pem"
    _write_pubkey(priv, pub)
    dist = _build_signed_release(tmp_path / "release", priv)
    outside = tmp_path / "outside.js"
    outside.write_bytes(b"secret")
    (dist / "assets" / "link.js").symlink_to(outside)
    with pytest.raises(ReleaseVerificationError):
        verify_release(dist, pub)


def test_release_without_index_html_is_refused(tmp_path: Path):
    """A release that verifies cryptographically but has no entry document is refused."""
    priv = Ed25519PrivateKey.generate()
    pub = tmp_path / "release-pubkey.pem"
    _write_pubkey(priv, pub)
    dist = _build_signed_release(
        tmp_path / "release", priv, files={"assets/app.Ds9f0a1b.js": b"export const x=1;\n"}
    )
    with pytest.raises(ReleaseVerificationError):
        verify_release(dist, pub)
