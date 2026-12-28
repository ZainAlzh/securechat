"""Encrypted blob store for the SecureChat blind relay (Task 2.6, spec H7 / L2).

Attachments are encrypted CLIENT-SIDE (Phase 1 / §5.4): the browser uploads an
already-ciphertext blob, the server stores it OPAQUELY, and the per-file key +
nonce + blob id + content-type live inside the E2EE message (never here). This
module therefore treats every blob as an opaque byte string — it NEVER parses,
sniffs, transforms, or renders image / SVG / HTML content, and it never derives a
path or id from any client input (no original filename, spec H7).

What this module enforces (spec H7 / L2 / amendment B10, B8):

  * RANDOM OPAQUE IDS — each blob gets a high-entropy `secrets.token_urlsafe` id;
    the on-disk filename is that id (sharded), never the client filename.
  * SIZE CAP — an upload larger than the configured max (default 25 MB) -> 413.
  * PER-USER QUOTA + GLOBAL CAP (B10) — an upload that would push the uploader
    over their quota OR the store over its global cap -> 429. A stored blob is
    NEVER evicted to make room for a new one (no silent data loss).
  * MEMBERSHIP (B8) — a blob belongs to a conversation; only that conversation's
    two members may fetch it. A non-member gets 403 and no bytes leak. The conv id
    is validated against the fixed 2-DM allowlist before anything is stored.
  * AUTH GATES EVERYTHING (B4) — both routes reuse the SAME authenticated-session
    gate (resolved Tailscale identity + verified Ed25519 challenge + origin guard)
    the rest of the API uses; it is injected as `require_session`.

Retention (L2 / B10, policy DEFINED here, GC wired by the maintenance/deploy
layer, not invoked per-request): unreferenced/draft blobs are GC'd after a short
TTL and a blob expires together with the message that references it. The policy
constants live in `BlobRetentionPolicy`; this module exposes them and the helpers
to apply them, but never deletes a referenced blob.

Discipline (blind relay): no plaintext / keys / passphrase / filename is ever
stored or logged; rejections are generic. All DB access is parameterized (db.py).
"""

from __future__ import annotations

import asyncio

import os
import secrets
import time
from dataclasses import dataclass
from pathlib import Path
from collections.abc import Callable

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from starlette.datastructures import UploadFile as StarletteUploadFile
from starlette.formparsers import MultiPartException, MultiPartParser

from .db import Db

__all__ = [
    "DEFAULT_GLOBAL_CAP_BYTES",
    "DEFAULT_MAX_BLOB_BYTES",
    "DEFAULT_PER_USER_QUOTA_BYTES",
    "DEFAULT_UNREFERENCED_TTL_S",
    "BlobRetentionPolicy",
    "BlobStore",
    "build_blobs_router",
    "gc_unreferenced_blobs",
]

# Per-blob size cap (spec §5.4: 25 MB/image, configurable).
DEFAULT_MAX_BLOB_BYTES = 25 * 1024 * 1024
# Per-user disk quota and the store-wide global cap (B10). Generous defaults that
# the deploy layer overrides via config; the gate is what matters, not the value.
DEFAULT_PER_USER_QUOTA_BYTES = 1 * 1024 * 1024 * 1024  # 1 GiB / user
DEFAULT_GLOBAL_CAP_BYTES = 4 * 1024 * 1024 * 1024  # 4 GiB total
# How long an UNREFERENCED (draft) blob may live before GC (L2 / B10).
DEFAULT_UNREFERENCED_TTL_S = 24 * 3600  # 24h

# The id is the only thing in a request path; require it to look like one of our
# tokens so a fetch can never be coerced into a directory traversal. token_urlsafe
# yields [A-Za-z0-9_-]; reject anything else outright (defence in depth on top of
# the DB lookup, which is the real authority).
_ID_ALPHABET = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
)

# Number of random bytes behind a blob id (~43 url-safe chars of entropy).
_ID_BYTES = 32

# Multipart framing (boundaries + part headers) adds a little to the raw body
# beyond the file bytes. The Content-Length precheck allows this slack so a
# legitimate at-the-cap upload is not falsely rejected; the streamed read of the
# decoded part is the real authority on the actual file size.
_MULTIPART_OVERHEAD_SLACK = 8 * 1024


@dataclass(frozen=True)
class BlobRetentionPolicy:
    """The retention policy (spec L2 / amendment B10), defined explicitly.

    * `unreferenced_ttl_s` — an unreferenced/draft blob (uploaded but never bound
      into a delivered message) is eligible for GC after this many seconds.
    * a blob is expired TOGETHER with the message that references it (so message
      retention drives blob retention) — enforced by the maintenance sweep, never
      by evicting a referenced blob to free space.

    Backups are ciphertext-only + access-controlled (L2); that is a deploy-layer
    property, recorded here so the policy lives in one place.
    """

    unreferenced_ttl_s: int = DEFAULT_UNREFERENCED_TTL_S


class BlobStore:
    """Opaque on-disk store for encrypted blobs.

    The bytes are written verbatim and read back verbatim — the store has NO
    concept of image/SVG/HTML, mime, or the client filename. Files are named by
    the random blob id (sharded into a 2-char prefix dir to avoid one huge flat
    directory) under `root`. The store is intentionally tiny: id generation, an
    atomic write, an exact read, and a delete (used only by the GC sweep, never to
    make room for a new upload).
    """

    def __init__(self, root: str | Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def new_id() -> str:
        """A fresh high-entropy opaque blob id (url-safe, no padding)."""
        return secrets.token_urlsafe(_ID_BYTES)

    @staticmethod
    def is_valid_id(blob_id: str) -> bool:
        """True iff `blob_id` is a well-formed opaque token (defence in depth
        against path traversal — the DB lookup is the real authority)."""
        return (
            bool(blob_id)
            and len(blob_id) <= 128
            and all(c in _ID_ALPHABET for c in blob_id)
        )

    def _path_for(self, blob_id: str) -> Path:
        # Shard by the first 2 chars of the (already validated) id. The path is
        # derived ONLY from the random id, never from client input (H7).
        shard = blob_id[:2]
        return self.root / shard / blob_id

    def write(self, blob_id: str, data: bytes) -> str:
        """Write `data` for `blob_id` and return the on-disk path string.

        Atomic: write to a temp file then rename, so a fetch never sees a partial
        blob. The directory + filename are derived only from the random id."""
        dest = self._path_for(blob_id)
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_name(dest.name + ".tmp-" + secrets.token_hex(8))
        with open(tmp, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, dest)
        return str(dest)

    def read(self, path: str) -> bytes:
        """Return the EXACT stored bytes for a blob's on-disk path."""
        with open(path, "rb") as fh:
            return fh.read()

    def delete(self, path: str) -> None:
        """Remove a blob file (GC sweep only — never to free space for an upload)."""
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass


def build_blobs_router(
    *,
    db: Db,
    blob_store: BlobStore,
    require_session: Callable[[Request], object],
    allowed_conversations: dict[str, tuple[str, str]],
    max_blob_bytes: int = DEFAULT_MAX_BLOB_BYTES,
    per_user_quota_bytes: int = DEFAULT_PER_USER_QUOTA_BYTES,
    global_cap_bytes: int = DEFAULT_GLOBAL_CAP_BYTES,
) -> APIRouter:
    """Build the `POST /blobs` + `GET /blobs/{id}` router.

    `require_session` is the SHARED B4 gate from `api.build_api` (resolved
    identity + verified challenge + origin guard); it returns the authenticated
    `_Session` (we only read `.user_id`). `allowed_conversations` is the fixed
    2-DM allowlist so an upload can only target a real conversation.
    """
    router = APIRouter()

    def _members_or_reject(conv_id: str) -> tuple[str, str]:
        members = allowed_conversations.get(conv_id)
        if members is None:
            # Not a real conversation (not in the 2-DM allowlist) — generic reject.
            raise HTTPException(status_code=400, detail="bad request")
        return members

    @router.post("/blobs")
    async def upload_blob(request: Request, sess=Depends(require_session)):
        """Store one opaque encrypted blob. Multipart `file` field carries the
        ciphertext; `X-Conversation` names the (allowlisted) DM it belongs to.

        Order of checks (fail closed — and CRUCIALLY auth-before-parse):
          1. B4 session gate (auth + challenge + origin) runs as a FastAPI
             DEPENDENCY (`Depends(require_session)`), which resolves BEFORE the
             request body is read. The route declares NO body parameter, so the
             multipart stream is NOT consumed until we choose to parse it below —
             an unauthenticated upload is rejected without ever spooling a body.
          2. cheap `Content-Length` precheck -> obviously-oversize body is 413
             before any parsing,
          3. the conversation is real AND the uploader is a member (B8) — read
             from the header, still no body parse,
          4. parse the multipart with a bounded part size + a HARD streamed cap
             -> over cap is 413 (never buffering an unbounded body in memory),
          5. ATOMIC quota/global-cap reservation + metadata insert -> 429 if it
             would exceed either cap (never evicting a stored blob; no TOCTOU),
          6. mint a random opaque id, write the bytes, commit the reservation.
        """
        user_id = sess.user_id

        # (2) Cheap precheck: a declared Content-Length over the cap is rejected
        # before we read or parse anything. (The streamed read below is the real
        # authority — a lying/absent Content-Length cannot bypass the cap.)
        clen = request.headers.get("content-length")
        if clen is not None:
            try:
                if int(clen) > max_blob_bytes + _MULTIPART_OVERHEAD_SLACK:
                    raise HTTPException(status_code=413, detail="payload too large")
            except ValueError:
                raise HTTPException(status_code=400, detail="bad request") from None

        # (3) Membership from the header — no body parse needed yet (B8).
        x_conversation = request.headers.get("x-conversation")
        if not x_conversation:
            raise HTTPException(status_code=400, detail="bad request")
        members = _members_or_reject(x_conversation)
        if user_id not in members:
            # Cannot attach into a conversation you are not a member of (B8).
            raise HTTPException(status_code=403, detail="forbidden")

        # (4) Parse the multipart body ourselves, NOW (after auth), with a bounded
        # per-part size so the parser cannot buffer an unbounded part, then read
        # the single `file` part with a hard streamed cap. We never parse the
        # CONTENT — it is opaque ciphertext.
        data = await _read_multipart_capped(request, max_blob_bytes)
        if data is None:
            raise HTTPException(status_code=413, detail="payload too large")
        size = len(data)

        # (5) Reserve quota + global cap ATOMICALLY with the metadata insert so two
        # concurrent uploads cannot both pass the check and then both exceed a cap
        # (Finding 2 — TOCTOU). The conversation row is ensured in the same
        # transaction so the blob FK holds (§5.4: a blob is uploaded BEFORE its
        # message, so the conversation may have no messages yet). We mint the id +
        # write the bytes first, then commit the reservation; on a quota miss we
        # delete the just-written file so no orphan is left.
        blob_id = blob_store.new_id()
        path = await asyncio.to_thread(blob_store.write, blob_id, data)
        try:
            reserved = await asyncio.to_thread(
                db.reserve_and_insert_blob,
                blob_id=blob_id,
                conv_id=x_conversation,
                owner_id=user_id,
                size=size,
                path=path,
                member_a=members[0],
                member_b=members[1],
                per_user_quota_bytes=per_user_quota_bytes,
                global_cap_bytes=global_cap_bytes,
            )
        except Exception:
            await asyncio.to_thread(blob_store.delete, path)
            raise
        if not reserved:
            # Over the per-user quota or the global cap — reject (never evict).
            await asyncio.to_thread(blob_store.delete, path)
            raise HTTPException(status_code=429, detail="quota exceeded")
        return {"blobId": blob_id}

    @router.get("/blobs/{blob_id}")
    def fetch_blob(request: Request, blob_id: str):
        """Return the EXACT opaque bytes of a blob to a MEMBER of its conversation.

        A non-member gets 403 (B8); an unknown/malformed id gets 404. The response
        is always `application/octet-stream` + `attachment` — the server never
        serves a blob inline, sniffs its type, or renders image/SVG/HTML (H7).
        """
        sess = require_session(request)  # B4 gate (no origin needed on safe GET)
        user_id = sess.user_id

        if not blob_store.is_valid_id(blob_id):
            # Malformed id can never be one of ours — 404 (no traversal, no oracle).
            raise HTTPException(status_code=404, detail="not found")
        meta = db.get_blob(blob_id)
        if meta is None:
            raise HTTPException(status_code=404, detail="not found")

        members = allowed_conversations.get(meta["conv_id"])
        if members is None or user_id not in members:
            # Not a member of the blob's conversation — 403, never leak bytes (B8).
            raise HTTPException(status_code=403, detail="forbidden")

        try:
            data = blob_store.read(meta["path"])
        except FileNotFoundError:
            # Metadata exists but the file is gone (e.g. mid-GC). Fail closed as a
            # generic 404 rather than a 500 stack trace — never leak detail.
            raise HTTPException(status_code=404, detail="not found") from None
        return Response(
            content=data,
            media_type="application/octet-stream",
            headers={
                # Force a download; never let a browser render the bytes inline.
                # No original filename is ever included (H7).
                "Content-Disposition": "attachment",
                "X-Content-Type-Options": "nosniff",
            },
        )

    return router


def gc_unreferenced_blobs(
    *,
    db: Db,
    blob_store: BlobStore,
    policy: BlobRetentionPolicy,
    now: int | None = None,
) -> int:
    """Garbage-collect UNREFERENCED (draft/orphan) blobs older than the TTL.

    This is the maintenance sweep implementing the spec L2 / B10 retention policy.
    It is invoked by the deploy/maintenance layer (e.g. a periodic timer), NOT per
    request — exposed here (and tested) so the policy is concretely implementable,
    not just documented.

    BLIND-RELAY reference model (why this is structural, not content-based): the
    blob<->message link lives ENCRYPTED inside the message ciphertext, so the
    server can never match a blob id to the message that embeds it. We mark a blob
    referenced once a message is appended to its conversation AT/AFTER the blob was
    uploaded — the §5.4 flow is "upload the blob, THEN post the message that
    embeds it", so a following message means the upload was used. A blob is a
    collectable DRAFT only if it is older than `policy.unreferenced_ttl_s` AND no
    message has been appended to its conversation since it was uploaded. This never
    deletes a blob once the conversation moved on past it, and ties a blob's
    lifetime to its conversation's messages (expire together). It is deliberately
    conservative: it can keep an unused draft alive longer (a later message in the
    conversation "protects" it) but it will NEVER collect a blob a real message may
    reference — the safe direction for a store that cannot read the true link.

    Returns the number of blobs collected. `now` is injectable for tests.
    """
    when = int(time.time()) if now is None else int(now)
    cutoff = when - int(policy.unreferenced_ttl_s)
    # The DB does the select+delete of ROWS atomically (so a concurrent message
    # insert cannot race in and leave a referenced blob deleted); we then unlink
    # the returned files. A file briefly outliving its row is harmless — without a
    # row it is neither fetchable nor re-selected.
    paths = db.collect_unreferenced_blobs(cutoff)
    for path in paths:
        blob_store.delete(path)
    return len(paths)


async def _read_multipart_capped(request: Request, max_bytes: int) -> bytes | None:
    """Parse the multipart body NOW (called after auth) and return the `file`
    part's bytes, capped at `max_bytes`.

    Returns the bytes if within the cap, or None if the body exceeds it (the
    caller maps that to 413). The bytes are opaque ciphertext — never
    parsed/sniffed/transformed. On a malformed multipart body we raise a generic
    400 (no detail leaked).

    IMPORTANT (memory/disk DoS): Starlette's `request.form(max_part_size=...)` does
    NOT bound a FILE part — it spools file bytes to a temp file with no size check
    (formparsers.py `on_part_data`). A missing/chunked Content-Length would let an
    attacker spool an unbounded file to disk before any cap applied. So we cap the
    RAW request stream FIRST: read at most `max_bytes + slack` bytes off the wire,
    rejecting the moment it is exceeded (None -> 413), and only THEN hand the
    already-bounded body to the multipart parser. Nothing oversized is ever spooled
    or buffered beyond the cap + a small multipart-framing slack.
    """
    limit = max_bytes + _MULTIPART_OVERHEAD_SLACK
    raw = bytearray()
    async for chunk in request.stream():
        raw.extend(chunk)
        if len(raw) > limit:
            # Stop draining and reject — never spool an oversized body.
            return None

    # Parse the already-bounded body in-memory. We feed the buffered bytes to the
    # multipart parser via a one-shot async stream so no temp file larger than the
    # cap can exist. The parser's own per-part check is a belt-and-suspenders only;
    # the real bound is the raw cap above.
    async def _one_shot():
        yield bytes(raw)

    try:
        parser = MultiPartParser(
            request.headers,
            _one_shot(),
            max_part_size=limit,
        )
        form = await parser.parse()
    except MultiPartException:
        # Malformed multipart (bad/missing boundary, oversized part, etc.).
        raise HTTPException(status_code=400, detail="bad request") from None
    except (KeyError, ValueError, AssertionError):
        # Not a multipart request at all (e.g. NO Content-Type -> KeyError) or
        # otherwise un-parseable. Fail closed as a generic 400 — never a 500 that
        # could leak a stack trace.
        raise HTTPException(status_code=400, detail="bad request") from None
    try:
        part = form.get("file")
        if not isinstance(part, StarletteUploadFile):
            # No file part (or a plain text field) — treat as a bad request.
            raise HTTPException(status_code=400, detail="bad request")
        data = await part.read()
        if len(data) > max_bytes:
            return None
        return data
    finally:
        await form.close()
