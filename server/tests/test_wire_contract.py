"""Cross-component wire-format contract tests (the base64url-no-padding fix).

The browser client speaks libsodium `URLSAFE_NO_PADDING` (base64url, no `=` pad)
at EVERY wire base64 field (`client/src/crypto/b64.ts`). The server previously used
Python STANDARD base64 (`+`/`/`, `=` pad) at the crypto/wrapped-blob wire sites, so
real browser values were rejected and server-produced values couldn't be decoded
by the browser. These tests pin the fixed contract end-to-end through the actual
routes / the challenge verify path — feeding the server the SAME bytes a browser
sends, and asserting the standard-base64 dialect is now REJECTED.

The shared test harness already encodes with base64url (see `_securechat_testkit.b64`),
so the broad suite proves acceptance of the browser format; this file adds the
focused, explicit cases the fix calls for.
"""

from __future__ import annotations

import base64

import pytest
from nacl.signing import SigningKey

from securechat_server.challenge import ChallengeStore
from securechat_server.wire_b64 import WireB64Error, decode_wire
from _securechat_testkit import (  # type: ignore[import-not-found]
    _b64decode,
    b64,
    compute_key_id,
    make_box_pub,
    make_harness,
    public_bundle,
    wrapped_keys,
)

# `app_ctx` is auto-discovered as a fixture from conftest.

BINDING = dict(
    user_id="alice",
    login="alice@example.invalid",
    src_ip="100.64.0.30",
    origin="https://securechat.tailnet.ts.net",
)


def _std_b64(raw: bytes) -> str:
    """STANDARD base64 (alphabet +/, with `=` pad) — the WRONG dialect the browser
    never sends. The server must REJECT this at every wire site."""
    return base64.b64encode(raw).decode("ascii")


def _wrong_dialect(raw: bytes) -> str:
    """A GENUINELY wrong-dialect string for `raw`: a standard/non-canonical base64
    encoding that the browser would NEVER send and that `decode_wire` MUST reject.

    A standard-base64 value containing no `+`/`/` is byte-identical to base64url
    (so accepting it would be harmless and correct) — only a `+`/`/`, or a
    non-canonical pad, makes it genuinely the wrong dialect. We deterministically
    force one of those:
      * if the natural standard form has `+`/`/`, use it;
      * else flip one base64url `-`/`_` to its standard twin `+`/`/`;
      * else (the rare all-alnum case) over-pad — also non-canonical.
    The result is ALWAYS rejected by `decode_wire` — which the caller asserts — so
    the test is deterministic regardless of the random key/nonce bytes."""
    std = base64.b64encode(raw).decode("ascii")
    if "+" in std or "/" in std:
        out = std
    else:
        url = base64.urlsafe_b64encode(raw).decode("ascii")
        if "-" in url:
            out = url.replace("-", "+", 1)
        elif "_" in url:
            out = url.replace("_", "/", 1)
        else:
            # All-alnum encoding: over-pad to make it non-canonical for the codec.
            out = url.rstrip("=") + "=" * 4
    # Self-check the helper's contract: it is genuinely the wrong dialect.
    try:
        decode_wire(out)
    except WireB64Error:
        return out
    raise AssertionError(f"_wrong_dialect produced an ACCEPTED value: {out!r}")


# --------------------------------------------------------------------------- #
# 1. Challenge verify accepts base64url; rejects standard base64.              #
# --------------------------------------------------------------------------- #
def test_challenge_verify_accepts_base64url_signature_and_key():
    """A base64url (no padding) signature + signing key — exactly what the browser
    sends — is ACCEPTED by the challenge verify path."""
    store = ChallengeStore()
    sk = SigningKey.generate()
    sid = "session-url"
    ch = store.issue(sid, **BINDING)

    sig_b64url = b64(sk.sign(ch.nonce).signature)
    pub_b64url = b64(bytes(sk.verify_key))
    assert store.verify(sid, sig_b64url, pub_b64url, **BINDING) is True


def test_challenge_verify_rejects_standard_base64_signature():
    """A wrong-DIALECT signature (standard base64 with `+`/`/`) must fail closed —
    the browser never produces it, so it is the wrong-dialect / attacker case.

    Deterministic: `_wrong_dialect` guarantees a `+`/`/` (the genuinely-wrong char;
    a `=`-only standard string is byte-identical to base64url and not an exploit),
    and a fixed-seed key makes the signature reproducible."""
    store = ChallengeStore()
    sk = SigningKey(b"\x11" * 32)  # fixed seed -> deterministic sig bytes
    pub_b64url = b64(bytes(sk.verify_key))

    sid = "session-std-sig"
    ch = store.issue(sid, **BINDING)
    bad_sig = _wrong_dialect(sk.sign(ch.nonce).signature)  # self-validates rejection
    assert store.verify(sid, bad_sig, pub_b64url, **BINDING) is False


def test_challenge_verify_rejects_standard_base64_pubkey():
    """A wrong-DIALECT signing pubkey (standard base64 with `+`/`/`) is rejected."""
    store = ChallengeStore()
    sk = SigningKey(b"\x22" * 32)  # fixed seed -> deterministic key bytes
    sid = "session-std-pub"
    ch = store.issue(sid, **BINDING)
    sig_b64url = b64(sk.sign(ch.nonce).signature)
    bad_pub = _wrong_dialect(bytes(sk.verify_key))  # self-validates rejection
    assert store.verify(sid, sig_b64url, bad_pub, **BINDING) is False


# --------------------------------------------------------------------------- #
# 2. Wrapped ciphertext round-trips init -> GET /identity/me/wrapped.          #
# --------------------------------------------------------------------------- #
def test_wrapped_ciphertext_roundtrips_base64url(app_ctx):
    """A base64url wrapped.ciphertext uploaded at /identity/init comes back, byte
    for byte, from GET /identity/me/wrapped — and the returned value decodes with
    the BROWSER's base64url decoder. This proves the CIPHERTEXT wire-format
    round-trip. (The wrapped secretbox `nonce` — also required for roaming unlock —
    is now persisted+returned too; its round-trip is covered in test_kdf_nonce.py.)"""
    z = make_harness(app_ctx, "alice", init=False)
    secret = bytes(range(256))  # exercises bytes that base64url encodes with -_
    wrapped = wrapped_keys("alice")
    wrapped["ciphertext"] = b64(secret)  # base64url, like the browser
    r = z.post(
        "/identity/init",
        json={"bundle": public_bundle(z.sign_key, "alice"), "wrapped": wrapped},
    )
    assert r.status_code == 200, r.text

    got = z.get("/identity/me/wrapped")
    assert got.status_code == 200, got.text
    ct = got.json()["ciphertext"]
    # The server returns base64url-no-padding; the browser decoder recovers the
    # exact bytes. A standard-base64 decoder would NOT (different alphabet).
    assert _b64decode(ct) == secret
    assert "=" not in ct  # no-padding, like the client


# --------------------------------------------------------------------------- #
# 3. Malformed wrapped.ciphertext -> clean HTTP 400 (not 500), nothing written.#
# --------------------------------------------------------------------------- #
def test_init_malformed_wrapped_ciphertext_returns_400(app_ctx):
    """A malformed wrapped.ciphertext at /identity/init is a clean 400 (generic —
    no detail leak), not an uncaught 500; and nothing is written (init not done)."""
    z = make_harness(app_ctx, "alice", init=False)
    wrapped = wrapped_keys("alice")
    wrapped["ciphertext"] = "this is not valid base64url!!"  # space + '!' -> junk
    r = z.post(
        "/identity/init",
        json={"bundle": public_bundle(z.sign_key, "alice"), "wrapped": wrapped},
    )
    assert r.status_code == 400, r.text
    assert r.json() == {"detail": "bad request"}  # generic, no internal detail

    # Fail-closed: nothing was written, so a clean re-init with a GOOD value works.
    wrapped["ciphertext"] = b64(b"now-valid")
    r2 = z.post(
        "/identity/init",
        json={"bundle": public_bundle(z.sign_key, "alice"), "wrapped": wrapped},
    )
    assert r2.status_code == 200, r2.text


def test_init_standard_base64_ciphertext_returns_400(app_ctx):
    """Standard base64 (with '+'/'/') in wrapped.ciphertext is the wrong dialect →
    rejected as a clean 400, never silently accepted."""
    z = make_harness(app_ctx, "alice", init=False)
    wrapped = wrapped_keys("alice")
    # Bytes whose STANDARD base64 contains '/' (0xFF 0xFE 0xFD -> '//79').
    wrapped["ciphertext"] = _std_b64(b"\xff\xfe\xfd")
    assert ("+" in wrapped["ciphertext"]) or ("/" in wrapped["ciphertext"])
    r = z.post(
        "/identity/init",
        json={"bundle": public_bundle(z.sign_key, "alice"), "wrapped": wrapped},
    )
    assert r.status_code == 400, r.text


# --------------------------------------------------------------------------- #
# 3b. Opaque pass-throughs (kdfSalt + secretbox nonce) are VALIDATED — not     #
#     transformed — against the same no-padding wire rule.                     #
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("field", ["kdfSalt", "nonce"])
def test_init_malformed_kdf_salt_or_nonce_returns_400(app_ctx, field):
    """A `kdfSalt`/`nonce` that violates the base64url-no-padding wire contract is a
    clean 400 at /identity/init (not silently stored), and nothing is written."""
    z = make_harness(app_ctx, "alice", init=False)
    wrapped = wrapped_keys("alice")
    wrapped[field] = _std_b64(b"\xff\xfe\xfd")  # standard base64 (+/) — wrong dialect
    assert ("+" in wrapped[field]) or ("/" in wrapped[field]) or ("=" in wrapped[field])
    r = z.post(
        "/identity/init",
        json={"bundle": public_bundle(z.sign_key, "alice"), "wrapped": wrapped},
    )
    assert r.status_code == 400, r.text
    assert r.json() == {"detail": "bad request"}  # generic, no internal detail
    # Fail-closed: nothing written, so a clean re-init with GOOD values still works.
    r2 = z.post(
        "/identity/init",
        json={"bundle": public_bundle(z.sign_key, "alice"), "wrapped": wrapped_keys("alice")},
    )
    assert r2.status_code == 200, r2.text


def test_init_padded_nonce_returns_400(app_ctx):
    """A `nonce` carrying a `=` pad (non-conformant — the browser never pads) is a
    clean 400 (proves the no-PADDING half of the rule, not just the alphabet)."""
    z = make_harness(app_ctx, "alice", init=False)
    wrapped = wrapped_keys("alice")
    # 1 raw byte -> "AA" canonical; "AA==" is the padded (rejected) form.
    wrapped["nonce"] = "AA=="
    r = z.post(
        "/identity/init",
        json={"bundle": public_bundle(z.sign_key, "alice"), "wrapped": wrapped},
    )
    assert r.status_code == 400, r.text


@pytest.mark.parametrize("field", ["kdfSalt", "nonce"])
def test_rotate_malformed_kdf_salt_or_nonce_returns_400(app_ctx, field):
    """The same validation guards /identity/rotate: a malformed opaque `kdfSalt`/
    `nonce` is a clean 400 and no pending row is created (the account is not
    send-blocked by a malformed rotation)."""
    z = make_harness(app_ctx, "alice")  # authed + init'd
    new_sk = SigningKey.generate()
    new_sign_pub = b64(bytes(new_sk.verify_key))
    new_box_pub = make_box_pub(b"hyg-rotate-box")
    new_key_id = compute_key_id(new_sign_pub, new_box_pub)
    wrapped = {
        "userId": "alice",
        "kdfSalt": b64(b"salt-ok"),
        "kdfOps": 2,
        "kdfMem": 268435456,
        "kdfAlg": 2,
        "nonce": b64(b"nonce-ok"),
        "ciphertext": b64(b"wrapped-ok"),
    }
    wrapped[field] = _std_b64(b"\xff\xfe\xfd")  # wrong dialect for the opaque field
    body = {
        "bundle": {
            "userId": "alice",
            "boxPub": new_box_pub,
            "signPub": new_sign_pub,
            "keyId": new_key_id,
        },
        "wrapped": wrapped,
        "oldKeySignature": b64(z.sign_key.sign(new_key_id.encode()).signature),
    }
    r = z.post("/identity/rotate", json=body)
    assert r.status_code == 400, r.text
    # No pending rotation was created -> sends are NOT blocked by the bad request.
    assert z.get("/me").json()["keyChangePending"] is False


# --------------------------------------------------------------------------- #
# 4. Key rotation accepts a base64url old-key signature.                       #
# --------------------------------------------------------------------------- #
def test_rotation_accepts_base64url_old_key_signature(app_ctx):
    """A rotation whose oldKeySignature + keys are base64url (browser format) is
    accepted and enters pending-reverify."""
    z = make_harness(app_ctx, "alice")  # init pins alice's first key

    new_sk = SigningKey.generate()
    new_sign_pub = b64(bytes(new_sk.verify_key))
    new_box_pub = make_box_pub(b"new-box")
    # keyId is now bound to the keys (Finding 3): compute it like the client.
    new_key_id = compute_key_id(new_sign_pub, new_box_pub)
    body = {
        "bundle": {
            "userId": "alice",
            "boxPub": new_box_pub,
            "signPub": new_sign_pub,
            "keyId": new_key_id,
        },
        "wrapped": {
            "userId": "alice",
            "kdfSalt": b64(b"salt2"),
            "kdfOps": 2,
            "kdfMem": 268435456,
            "kdfAlg": 2,
            "nonce": b64(b"nonce2"),
            "ciphertext": b64(b"rotated-wrapped"),
        },
        # Signed by the OLD pinned key over the NEW keyId bytes — base64url.
        "oldKeySignature": b64(z.sign_key.sign(new_key_id.encode()).signature),
    }
    r = z.post("/identity/rotate", json=body)
    assert r.status_code == 200, r.text
    assert r.json().get("status") == "pending"
    assert z.get("/me").json()["keyChangePending"] is True


def test_rotation_rejects_standard_base64_old_key_signature(app_ctx):
    """A wrong-DIALECT oldKeySignature (standard base64 with `+`/`/`) → fail closed
    (403), proving the rotation verify path no longer accepts standard base64. The
    wrong-dialect string is rejected by `decode_wire` before any signature check,
    so the rotation never reaches pending. Deterministic via `_wrong_dialect`."""
    z = make_harness(app_ctx, "alice")

    new_sk = SigningKey.generate()
    new_sign_pub = b64(bytes(new_sk.verify_key))
    new_box_pub = make_box_pub(b"new-box-2")
    # keyId bound to the keys (Finding 3) so this test exercises the SIGNATURE
    # dialect path (a bad-dialect sig), not the keyId-mismatch path.
    new_key_id = compute_key_id(new_sign_pub, new_box_pub)
    bad_sig = _wrong_dialect(z.sign_key.sign(new_key_id.encode()).signature)  # self-validates
    body = {
        "bundle": {
            "userId": "alice",
            "boxPub": new_box_pub,
            "signPub": new_sign_pub,
            "keyId": new_key_id,
        },
        "wrapped": {
            "userId": "alice",
            "kdfSalt": b64(b"salt3"),
            "kdfOps": 2,
            "kdfMem": 268435456,
            "kdfAlg": 2,
            "nonce": b64(b"nonce3"),
            "ciphertext": b64(b"rotated-wrapped-2"),
        },
        "oldKeySignature": bad_sig,
    }
    r = z.post("/identity/rotate", json=body)
    assert r.status_code == 403, r.text
    # Fail-closed: the rotation never landed (no pending state created).
    assert z.get("/me").json()["keyChangePending"] is False
