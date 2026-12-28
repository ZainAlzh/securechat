# server/tests/test_blobs.py
"""Tests for the encrypted blob store (Task 2.6, spec H7 / L2 / amendment B10, B8).

The blob store holds OPAQUE encrypted attachment bytes for the blind relay. The
server never parses image/SVG/HTML content, never derives a path or id from any
client input (no original filename), enforces the SAME B4 gate every other route
does (resolved Tailscale identity + verified Ed25519 challenge + origin guard),
and enforces membership: only the two members of a blob's conversation may fetch
it (B8 cross-DM test below).

Security/behaviour properties asserted here (the whole point of the task):

  * AUTH GATES EVERYTHING (B4): an unauthenticated upload/fetch is rejected; a
    wrong-origin upload is rejected by the origin guard.
  * SIZE CAP (spec §5.4): an upload over the configured cap (default 25 MB) -> 413.
  * QUOTA / GLOBAL CAP (B10): an upload that would exceed the per-user quota OR the
    global cap -> 429; a referenced/stored blob is never evicted to make room.
  * RANDOM OPAQUE ID (H7): the returned id is high-entropy, not derived from the
    filename or any input, and the on-disk path contains no original filename.
  * EXACT ROUND-TRIP (spec §7): GET returns the EXACT uploaded bytes with
    `Content-Type: application/octet-stream` + `Content-Disposition: attachment`.
  * MEMBERSHIP (B8): a NON-MEMBER of the blob's conversation gets 403 on fetch,
    and no bytes leak.

The wired app (membership API router for auth + the blob router sharing the same
session table) and the blob-aware harness live in `_securechat_testkit.py`.
"""

from __future__ import annotations

import os

from _securechat_testkit import (  # type: ignore[import-not-found]
    ACCOUNT_IP,
    WRITE_HEADERS,
    Harness,
    build_blob_app,
    make_blob_harness,
)
from fastapi.testclient import TestClient


# --------------------------------------------------------------------------- #
# B4: auth gates the blob routes                                               #
# --------------------------------------------------------------------------- #
def test_unauthenticated_upload_is_rejected(blob_ctx):
    app, store = blob_ctx
    h = Harness(app, store, "alice")  # NO handshake
    r = h.client.post(
        "/blobs",
        headers={**WRITE_HEADERS, "X-Conversation": "alice|bob"},
        files={"file": ("x", b"ciphertext-bytes", "application/octet-stream")},
    )
    assert r.status_code == 401


def test_unauthenticated_fetch_is_rejected(blob_ctx):
    app, store = blob_ctx
    h = Harness(app, store, "alice")  # NO handshake
    r = h.client.get("/blobs/anything")
    assert r.status_code == 401


def test_upload_with_foreign_origin_is_rejected(blob_ctx):
    z = make_blob_harness(blob_ctx, "alice")
    r = z.client.post(
        "/blobs",
        headers={
            z.SESSION_HEADER: z.session_id,
            "Origin": "https://evil.example.com",
            "Sec-Fetch-Site": "same-origin",
            "X-SecureChat": "1",
            "X-Conversation": "alice|bob",
        },
        files={"file": ("x", b"ciphertext-bytes", "application/octet-stream")},
    )
    assert r.status_code == 403


# --------------------------------------------------------------------------- #
# Round-trip: random opaque id, exact bytes, attachment headers                #
# --------------------------------------------------------------------------- #
def test_upload_returns_random_opaque_id_and_round_trips_exactly(blob_ctx):
    make_blob_harness(blob_ctx, "bob")
    z = make_blob_harness(blob_ctx, "alice")
    payload = b"\x00\x01\x02opaque-ciphertext\xff\xfe" * 32
    up = z.upload_blob("alice|bob", payload, filename="my-secret-photo.heic")
    assert up.status_code in (200, 201), up.text
    blob_id = up.json()["blobId"]
    # The id is a high-entropy opaque token, NOT derived from the filename.
    assert isinstance(blob_id, str) and len(blob_id) >= 22
    assert "my-secret-photo" not in blob_id and ".heic" not in blob_id

    got = z.get(f"/blobs/{blob_id}")
    assert got.status_code == 200
    # EXACT bytes back, served as an opaque attachment.
    assert got.content == payload
    assert got.headers["content-type"] == "application/octet-stream"
    assert "attachment" in got.headers.get("content-disposition", "").lower()
    # No original filename is ever echoed in the response.
    assert "my-secret-photo" not in got.headers.get("content-disposition", "")


def test_no_original_filename_or_input_path_on_disk(blob_ctx):
    # The on-disk store must never use the client filename or a client-derived
    # path (H7: no original filenames, no direct path serving).
    app, store, db, dbpath, data_dir = blob_ctx_full(blob_ctx)
    z = make_blob_harness(blob_ctx, "alice")
    up = z.upload_blob("alice|bob", b"abc123", filename="../../etc/passwd")
    # The upload must SUCCEED (so the assertion below is meaningful, not vacuous).
    assert up.status_code in (200, 201), up.text
    blob_id = up.json()["blobId"]
    # The id is not derived from the attacker filename, and the file lands inside
    # the data dir (never traverses out of it).
    assert "passwd" not in blob_id and "etc" not in blob_id
    meta = db.get_blob(blob_id)
    assert meta is not None
    assert os.path.realpath(meta["path"]).startswith(os.path.realpath(data_dir) + os.sep)
    # Nothing under the data dir carries the attacker filename or escapes the dir.
    for root, _dirs, files in os.walk(data_dir):
        for fn in files:
            assert "passwd" not in fn
            assert "etc" not in os.path.join(root, fn).replace(str(data_dir), "")


# --------------------------------------------------------------------------- #
# Size cap -> 413                                                              #
# --------------------------------------------------------------------------- #
def test_oversize_upload_is_rejected_413(blob_ctx_small_cap):
    # build_blob_app was given a tiny max-blob cap; an over-cap file part (whose
    # total multipart body still fits under the Content-Length precheck slack) is
    # rejected by the PART-level cap -> 413. This proves the cap is the real
    # authority, not just the Content-Length header.
    z = make_blob_harness(blob_ctx_small_cap, "alice")
    too_big = b"x" * 4096  # cap is 1024 in the small-cap fixture
    r = z.upload_blob("alice|bob", too_big)
    assert r.status_code == 413


def test_grossly_oversize_body_is_rejected_413(blob_ctx_small_cap):
    # A body far beyond the cap + slack is rejected up front (Content-Length
    # precheck / raw-stream cap) and is NEVER spooled to disk. cap=1024 here.
    z = make_blob_harness(blob_ctx_small_cap, "alice")
    huge = b"x" * (64 * 1024)
    r = z.upload_blob("alice|bob", huge)
    assert r.status_code == 413


# --------------------------------------------------------------------------- #
# Quota / global cap -> 429 (B10)                                              #
# --------------------------------------------------------------------------- #
def test_per_user_quota_exceeded_is_429(blob_ctx_small_quota):
    # The per-user quota in this fixture only fits one ~600B blob; the second
    # upload by the same user must be rejected with 429 (never evicting the first).
    z = make_blob_harness(blob_ctx_small_quota, "alice")
    first = z.upload_blob("alice|bob", b"y" * 600)
    assert first.status_code in (200, 201), first.text
    first_id = first.json()["blobId"]
    second = z.upload_blob("alice|bob", b"z" * 600)
    assert second.status_code == 429
    # The already-stored blob was NOT evicted to make room (B10).
    assert z.get(f"/blobs/{first_id}").status_code == 200


def test_global_cap_exceeded_is_429(blob_ctx_small_global):
    # The global cap fits one ~600B blob; a SECOND upload by a DIFFERENT user
    # (so per-user quota is irrelevant) is rejected by the global cap with 429.
    bob = make_blob_harness(blob_ctx_small_global, "bob")
    z = make_blob_harness(blob_ctx_small_global, "alice")
    first = z.upload_blob("alice|bob", b"a" * 600)
    assert first.status_code in (200, 201), first.text
    # bob uploads into the same conversation; the global cap (not bob's quota)
    # rejects it -> 429.
    second = bob.upload_blob("alice|bob", b"b" * 600)
    assert second.status_code == 429


# --------------------------------------------------------------------------- #
# Membership / cross-DM (B8): a non-member cannot fetch                        #
# --------------------------------------------------------------------------- #
def test_cross_dm_non_member_cannot_fetch_blob(blob_ctx):
    # alice uploads into the alice|bob conversation; carol (a member of NEITHER
    # alice|bob) must not be able to fetch it. B8 cross-DM attach+fetch test.
    make_blob_harness(blob_ctx, "bob")
    z = make_blob_harness(blob_ctx, "alice")
    up = z.upload_blob("alice|bob", b"members-only-ciphertext")
    assert up.status_code in (200, 201), up.text
    blob_id = up.json()["blobId"]

    carol = make_blob_harness(blob_ctx, "carol")
    r = carol.get(f"/blobs/{blob_id}")
    assert r.status_code == 403
    assert b"members-only-ciphertext" not in r.content


def test_member_bob_can_fetch_alice_uploaded_blob(blob_ctx):
    # The OTHER member of the conversation CAN fetch (membership, not ownership).
    bob = make_blob_harness(blob_ctx, "bob")
    z = make_blob_harness(blob_ctx, "alice")
    up = z.upload_blob("alice|bob", b"shared-with-bob")
    blob_id = up.json()["blobId"]
    got = bob.get(f"/blobs/{blob_id}")
    assert got.status_code == 200
    assert got.content == b"shared-with-bob"


def test_upload_to_disallowed_conversation_is_rejected(blob_ctx):
    # bob|carol is not in the fixed 2-DM allowlist -> reject the upload.
    z = make_blob_harness(blob_ctx, "alice")
    r = z.upload_blob("bob|carol", b"nope")
    assert r.status_code in (400, 403)


def test_fetch_unknown_blob_is_404(blob_ctx):
    z = make_blob_harness(blob_ctx, "alice")
    r = z.get("/blobs/this-id-does-not-exist")
    assert r.status_code == 404


def test_non_multipart_upload_is_400_not_500(blob_ctx):
    # An authenticated POST that is NOT multipart (no file part / no usable
    # Content-Type) must fail closed as a generic 400 — never a 500 stack trace.
    z = make_blob_harness(blob_ctx, "alice")
    r = z.client.post(
        "/blobs",
        headers={
            z.SESSION_HEADER: z.session_id,
            "Origin": "https://securechat.tailnet.ts.net",
            "Sec-Fetch-Site": "same-origin",
            "X-SecureChat": "1",
            "X-Conversation": "alice|bob",
        },
        content=b"not-a-multipart-body",
    )
    assert r.status_code == 400


def test_multipart_missing_file_field_is_400(blob_ctx):
    # A multipart body that has no `file` field is a bad request (400).
    z = make_blob_harness(blob_ctx, "alice")
    r = z.client.post(
        "/blobs",
        headers={
            z.SESSION_HEADER: z.session_id,
            "Origin": "https://securechat.tailnet.ts.net",
            "Sec-Fetch-Site": "same-origin",
            "X-SecureChat": "1",
            "X-Conversation": "alice|bob",
        },
        files={"wrongfield": ("x", b"data", "application/octet-stream")},
    )
    assert r.status_code == 400


# --------------------------------------------------------------------------- #
# Retention / GC (B10 / spec L2): unreferenced drafts age out; referenced stay #
# --------------------------------------------------------------------------- #
def test_gc_collects_old_unreferenced_draft_but_keeps_referenced(blob_ctx):
    # Blind-relay retention (conservative): a blob is collectable only if it is
    # older than the TTL AND no message has been appended to its conversation since
    # it was uploaded (the §5.4 upload-then-send flow never completed). A single
    # later message in a conversation "protects" its blobs (the server cannot read
    # the true encrypted link, so it errs on the side of keeping). The two
    # conversations are kept SEPARATE so each property is tested cleanly:
    #   * alice|carol: an OLD draft (no messages ever)        -> collected
    #   * alice|carol: a RECENT draft (within TTL)            -> kept
    #   * alice|bob : an OLD upload FOLLOWED by a message    -> kept (referenced)
    import time as _time

    from securechat_server.blobs import (  # type: ignore[import-not-found]
        BlobRetentionPolicy,
        BlobStore,
        gc_unreferenced_blobs,
    )

    app, store, db, dbpath, data_dir = blob_ctx_full(blob_ctx)
    make_blob_harness(blob_ctx, "bob")
    make_blob_harness(blob_ctx, "carol")
    z = make_blob_harness(blob_ctx, "alice")

    now = int(_time.time())
    # alice|carol: an OLD draft, never followed by any message.
    old_draft = z.upload_blob("alice|carol", b"old-orphan")
    old_id = old_draft.json()["blobId"]
    # alice|carol: a RECENT draft (uploaded "now", within TTL).
    recent_draft = z.upload_blob("alice|carol", b"recent-orphan")
    recent_id = recent_draft.json()["blobId"]
    # alice|bob: an upload that WILL be followed by a message (-> referenced).
    referenced = z.upload_blob("alice|bob", b"referenced-blob")
    ref_id = referenced.json()["blobId"]

    # Age the old draft + the referenced upload past the TTL (test-only direct
    # write). The recent draft stays at `now`.
    db._conn.execute(
        "UPDATE blobs SET created_at = ? WHERE blob_id IN (?, ?)",
        (now - 100_000, old_id, ref_id),
    )
    db._conn.commit()
    # Post a message in alice|bob AFTER the referenced upload -> protects it.
    env = {
        "v": 1,
        "convId": "alice|bob",
        "msgId": "m-ref-1",
        "senderId": "alice",
        "senderKeyId": "kid",
        "seq": 1,
        "sealed": {"alice": "ct_z", "bob": "ct_s"},
        "signature": "sig",
    }
    assert z.post(
        "/conversations/alice|bob/messages", json={"envelope": env}
    ).status_code in (200, 201)

    policy = BlobRetentionPolicy(unreferenced_ttl_s=3600)
    collected = gc_unreferenced_blobs(
        db=db, blob_store=BlobStore(data_dir), policy=policy, now=now
    )
    assert collected == 1  # only the old, unreferenced draft in alice|carol
    assert db.get_blob(old_id) is None  # collected
    assert db.get_blob(ref_id) is not None  # a message followed it -> kept
    assert db.get_blob(recent_id) is not None  # within TTL -> kept


# --------------------------------------------------------------------------- #
# fixtures (local to this test module — wire the api + blob routers together)  #
# --------------------------------------------------------------------------- #
import pytest  # noqa: E402


def _make(**kw):
    app, store, db, dbpath, data_dir = build_blob_app(**kw)
    return (app, store), (app, store, db, dbpath, data_dir)


def blob_ctx_full(ctx):
    """Recover the (app, store, db, dbpath, data_dir) tuple stashed on the app."""
    app = ctx[0]
    s = app.state
    return app, ctx[1], s.db, s.dbpath, s.data_dir


@pytest.fixture()
def blob_ctx():
    ctx, full = _make()
    app, store, db, dbpath, data_dir = full
    try:
        yield ctx
    finally:
        db.close()
        os.unlink(dbpath)


@pytest.fixture()
def blob_ctx_small_cap():
    ctx, full = _make(max_blob_bytes=1024)
    app, store, db, dbpath, data_dir = full
    try:
        yield ctx
    finally:
        db.close()
        os.unlink(dbpath)


@pytest.fixture()
def blob_ctx_small_quota():
    ctx, full = _make(per_user_quota_bytes=1000, global_cap_bytes=100_000)
    app, store, db, dbpath, data_dir = full
    try:
        yield ctx
    finally:
        db.close()
        os.unlink(dbpath)


@pytest.fixture()
def blob_ctx_small_global():
    # Per-user quota generous; the GLOBAL cap only fits one ~600B blob.
    ctx, full = _make(per_user_quota_bytes=1_000_000, global_cap_bytes=1000)
    app, store, db, dbpath, data_dir = full
    try:
        yield ctx
    finally:
        db.close()
        os.unlink(dbpath)
