"""Verify-before-serve for the signed client release (amendment B5 / spec C1).

This is the LIVE runtime half of the integrity gate the standalone
`deploy/verify_release.sh` expresses (and `deploy/SERVER_HOOK.md` specifies). The
server must NEVER serve a single byte of an unverified or tampered client bundle.

What it does, on startup, BEFORE the app serves anything:

  1. Verify the DETACHED Ed25519 signature (`release-manifest.json.sig`) over the
     EXACT bytes of `release-manifest.json` using the PINNED public key
     (configured via `SECURECHAT_RELEASE_PUBKEY`, read-only to the relay uid).
     A bad/missing/forged signature -> refuse.
     The pinned PUBLIC key is the trust root; the manifest is NEVER trust-on-first-use.
  2. Confirm every file listed in the manifest exists as a REGULAR file and its
     SHA-256 matches the signed manifest.
  3. Reject any served file on disk that is NOT in the manifest (block a smuggled
     asset) and any non-regular entry (symlink/fifo/socket/device — a symlink is
     invisible to a `-type f` enumeration yet a static server may follow it).
  4. Load every verified asset's bytes INTO MEMORY once, and serve ONLY those
     immutable in-memory bytes thereafter (the TOCTOU mitigation from SERVER_HOOK.md
     option (b)): a post-startup tamper of a file on disk can never be served because
     we never re-read disk per request.

On ANY failure this raises `ReleaseVerificationError`; the app factory turns that
into a fail-closed posture (refuse to serve the client). Nothing here logs secrets:
the only data involved is the public client bundle + its public manifest/signature.
"""

from __future__ import annotations

import hashlib
import json
import logging
import mimetypes
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType

from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

__all__ = [
    "ReleaseVerificationError",
    "VerifiedRelease",
    "load_pinned_verify_key",
    "verify_release",
]

_log = logging.getLogger("securechat.server")

MANIFEST_NAME = "release-manifest.json"
SIGNATURE_NAME = "release-manifest.json.sig"

# Generous bound on a single manifest: it is a small JSON of hashes. A
# pathologically huge file is a sign of tampering, not a real release.
_MAX_MANIFEST_BYTES = 8 * 1024 * 1024


class ReleaseVerificationError(Exception):
    """Raised when the client release cannot be verified against the pinned key.

    The message is GENERIC (no secret material is ever involved — the bundle and
    its manifest/signature are all public) but deliberately free of any path that
    could aid an attacker beyond what they already control.
    """


@dataclass(frozen=True)
class VerifiedRelease:
    """An immutable, fully-verified client release loaded into memory.

    `assets` maps each manifest relpath -> the EXACT verified bytes. `content_types`
    maps each relpath -> its Content-Type. `index_html` is the verified bytes of the
    SPA entry document (`index.html`). Nothing here is ever re-read from disk, so a
    post-startup on-disk tamper cannot be served (TOCTOU mitigation).

    The maps are stored as READ-ONLY views (`MappingProxyType`) so the verified set
    cannot be mutated after construction (defence-in-depth: `app.state.release` is
    process-global; an immutable view removes any accidental in-process mutation
    vector). `bytes` values are already immutable.
    """

    assets: Mapping[str, bytes]
    content_types: Mapping[str, str]
    release_hash: str
    version: str

    @property
    def index_html(self) -> bytes:
        return self.assets["index.html"]

    def has(self, relpath: str) -> bool:
        return relpath in self.assets

    def get(self, relpath: str) -> bytes | None:
        return self.assets.get(relpath)

    def content_type(self, relpath: str) -> str:
        return self.content_types.get(relpath, "application/octet-stream")


def load_pinned_verify_key(pubkey_path: Path) -> VerifyKey:
    """Load the pinned Ed25519 public key (SubjectPublicKeyInfo PEM) as a pynacl
    `VerifyKey`. The raw 32-byte key is extracted via `cryptography` (already an
    indirect dependency); pynacl then does the verification (matching challenge.py).

    Raises `ReleaseVerificationError` if the key is missing or not an Ed25519 key."""
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PublicKey,
        )
        from cryptography.hazmat.primitives.serialization import (
            Encoding,
            PublicFormat,
            load_pem_public_key,
        )
    except Exception as exc:  # pragma: no cover - cryptography is a transitive dep
        raise ReleaseVerificationError(
            "cannot load the pinned release public key (crypto backend unavailable)"
        ) from exc

    if not pubkey_path.is_file():
        raise ReleaseVerificationError("pinned release public key not found")
    try:
        pem = pubkey_path.read_bytes()
        key = load_pem_public_key(pem)
        if not isinstance(key, Ed25519PublicKey):
            raise ReleaseVerificationError("pinned release key is not an Ed25519 key")
        raw = key.public_bytes(Encoding.Raw, PublicFormat.Raw)
    except ReleaseVerificationError:
        raise
    except Exception as exc:
        raise ReleaseVerificationError("pinned release public key is unreadable") from exc
    return VerifyKey(raw)


def _is_regular_file(path: Path) -> bool:
    """True only for a real regular file — NOT a symlink, even one pointing at a
    regular file (`is_file()` would follow it). `lstat` does not follow."""
    try:
        import stat

        st = path.lstat()
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode)


def _enumerate_disk_files(dist_dir: Path) -> tuple[set[str], list[str]]:
    """Return (regular relpaths, non-regular relpaths) under `dist_dir`, excluding
    the manifest + signature by EXACT root path. A non-regular entry (symlink, fifo,
    socket, device) is reported separately so the caller can refuse the whole release.

    Directories are containers (fine). We walk WITHOUT following symlinks."""
    regular: set[str] = set()
    nonregular: list[str] = []
    excluded = {MANIFEST_NAME, SIGNATURE_NAME}
    import os
    import stat as _stat

    for root, dirs, files in os.walk(dist_dir, followlinks=False):
        root_path = Path(root)
        # A symlinked *directory* would appear in `dirs`; os.walk with
        # followlinks=False will not descend, but we must still flag it as a
        # non-regular entry so the release is refused.
        kept_dirs = []
        for d in dirs:
            dpath = root_path / d
            try:
                if _stat.S_ISLNK(dpath.lstat().st_mode):
                    rel = str(dpath.relative_to(dist_dir))
                    nonregular.append(rel)
                    continue
            except OSError:
                rel = str(dpath.relative_to(dist_dir))
                nonregular.append(rel)
                continue
            kept_dirs.append(d)
        dirs[:] = kept_dirs

        for name in files:
            fpath = root_path / name
            rel = str(fpath.relative_to(dist_dir))
            if rel in excluded:
                continue
            if _is_regular_file(fpath):
                regular.add(rel)
            else:
                nonregular.append(rel)
    return regular, nonregular


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_release(dist_dir: Path, pubkey_path: Path) -> VerifiedRelease:
    """Verify the release in `dist_dir` against the pinned key and load it to memory.

    Mirrors `deploy/verify_release.sh` (signature -> per-asset hash -> no-unlisted ->
    overall hash) and adds the in-memory load so the server serves only verified,
    immutable bytes. Raises `ReleaseVerificationError` on ANY failure (fail closed).
    """
    dist_dir = Path(dist_dir)
    if not dist_dir.is_dir():
        raise ReleaseVerificationError("release dir does not exist")

    manifest_path = dist_dir / MANIFEST_NAME
    signature_path = dist_dir / SIGNATURE_NAME
    # Refuse if either is a non-regular file (a symlink could redirect verification).
    if not _is_regular_file(manifest_path):
        raise ReleaseVerificationError("release manifest missing or not a regular file")
    if not _is_regular_file(signature_path):
        raise ReleaseVerificationError("release signature missing or not a regular file")

    if manifest_path.stat().st_size > _MAX_MANIFEST_BYTES:
        raise ReleaseVerificationError("release manifest is implausibly large")

    verify_key = load_pinned_verify_key(pubkey_path)

    # --- 1. signature over the EXACT manifest bytes (the trust anchor) -----------
    # Read the manifest bytes ONCE and verify + parse the SAME bytes (no re-read, so
    # a racing writer cannot present good bytes for verify and swap before parse).
    manifest_bytes = manifest_path.read_bytes()
    signature = signature_path.read_bytes()
    try:
        verify_key.verify(manifest_bytes, signature)
    except BadSignatureError as exc:
        raise ReleaseVerificationError(
            "release manifest signature does not verify against the pinned key"
        ) from exc
    except Exception as exc:
        raise ReleaseVerificationError("release signature verification failed") from exc

    # --- parse the verified manifest bytes --------------------------------------
    try:
        manifest = json.loads(manifest_bytes)
    except Exception as exc:
        raise ReleaseVerificationError("release manifest is not valid JSON") from exc
    if not isinstance(manifest, dict):
        raise ReleaseVerificationError("release manifest is malformed")

    files = manifest.get("files")
    if not isinstance(files, dict) or not files:
        raise ReleaseVerificationError("release manifest lists no files")
    manifest_release_hash = manifest.get("release_hash")
    if not isinstance(manifest_release_hash, str) or not manifest_release_hash:
        raise ReleaseVerificationError("release manifest has no release_hash")
    version = manifest.get("version")
    version = version if isinstance(version, str) else "?"

    # --- enumerate disk + refuse non-regular entries up front -------------------
    disk_regular, nonregular = _enumerate_disk_files(dist_dir)
    if nonregular:
        raise ReleaseVerificationError(
            "release dir contains a non-regular file (symlink/special) — refused"
        )

    listed: set[str] = set()
    for relpath, meta in files.items():
        if not isinstance(relpath, str) or not relpath:
            raise ReleaseVerificationError("release manifest has an invalid relpath")
        # A listed path must be relative + contained (no traversal, no absolute, no
        # parent escape). Vite hash-names are simple; refuse anything else.
        if relpath.startswith("/") or ".." in Path(relpath).parts or "\\" in relpath:
            raise ReleaseVerificationError("release manifest relpath escapes the dir")
        if not isinstance(meta, dict) or not isinstance(meta.get("sha256"), str):
            raise ReleaseVerificationError("release manifest entry is malformed")
        listed.add(relpath)

    # --- 2. no unlisted served files (block a smuggled asset) -------------------
    extra = disk_regular - listed
    if extra:
        raise ReleaseVerificationError(
            "release dir contains an unlisted served file (possible smuggled asset)"
        )

    # --- 3. every listed file exists (regular) + hash matches; load to memory ----
    assets: dict[str, bytes] = {}
    content_types: dict[str, str] = {}
    # Recompute the overall release hash from the canonical "<sha256>  <relpath>"
    # block over the LC_ALL=C-sorted relpaths (matching build_release.sh's ordering).
    canon_lines: list[str] = []
    for relpath in sorted(listed):  # default str sort == LC_ALL=C byte sort for ASCII
        want = files[relpath]["sha256"]
        fpath = dist_dir / relpath
        if not _is_regular_file(fpath):
            raise ReleaseVerificationError("a listed release asset is missing on disk")
        got = _sha256_file(fpath)
        if got != want:
            raise ReleaseVerificationError("a release asset hash does not match the manifest")
        data = fpath.read_bytes()
        # Defence-in-depth: re-hash the in-memory bytes we will actually serve, so the
        # bytes we cache are provably the verified ones (no read/hash race window).
        if hashlib.sha256(data).hexdigest() != want:
            raise ReleaseVerificationError("a release asset changed during load")
        assets[relpath] = data
        content_types[relpath] = _guess_content_type(relpath)
        canon_lines.append(f"{got}  {relpath}")

    # --- 4. overall release hash matches ----------------------------------------
    recomputed = hashlib.sha256(("\n".join(canon_lines) + "\n").encode("utf-8")).hexdigest()
    if recomputed != manifest_release_hash:
        raise ReleaseVerificationError("overall release hash mismatch")

    if "index.html" not in assets:
        raise ReleaseVerificationError("release has no index.html entry document")

    _log.info(
        "client release verified: version=%s files=%d (serving from memory)",
        version,
        len(assets),
    )
    return VerifiedRelease(
        assets=MappingProxyType(assets),
        content_types=MappingProxyType(content_types),
        release_hash=manifest_release_hash,
        version=version,
    )


def _guess_content_type(relpath: str) -> str:
    """Content-Type for a served asset. Force the security-relevant ones explicitly
    (the browser must see JS/CSS/HTML with the right type under `nosniff`)."""
    suffix = Path(relpath).suffix.lower()
    fixed = {
        ".html": "text/html; charset=utf-8",
        ".js": "text/javascript; charset=utf-8",
        ".mjs": "text/javascript; charset=utf-8",
        ".css": "text/css; charset=utf-8",
        ".json": "application/json; charset=utf-8",
        ".webmanifest": "application/manifest+json",
        ".map": "application/json; charset=utf-8",
        ".svg": "image/svg+xml",
        ".wasm": "application/wasm",
        ".woff2": "font/woff2",
        ".woff": "font/woff",
        ".ico": "image/x-icon",
        ".png": "image/png",
        ".webp": "image/webp",
        ".txt": "text/plain; charset=utf-8",
    }
    if suffix in fixed:
        return fixed[suffix]
    guessed, _ = mimetypes.guess_type(relpath)
    return guessed or "application/octet-stream"
