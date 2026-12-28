# server/tests/test_challenge.py
"""Tests for the Ed25519 possession challenge (Task 2.3, spec C2 / amendment B4).

The challenge proves the connecting browser holds the account's PINNED Ed25519
sign key — a possession proof, not an app password. Amendment B4 makes the
challenge a TYPED struct bound to {userId, tailnet login, source IP, session id,
origin, expiry}; verify re-checks that binding, the nonce is single-use, and it
expires after a short TTL.

The test SIGNS the issued nonce with `nacl.signing` (libsodium), mirroring what
the real browser client does, and the server verifies with the matching public
key. No private key or signature is ever stored server-side.
"""

import base64
import time

import pytest
from nacl.signing import SigningKey

from securechat_server.challenge import (
    ChallengeError,
    ChallengeStore,
)

# A stable identity binding used across the happy-path tests.
BINDING = dict(
    user_id="alice",
    login="alice@example.invalid",
    src_ip="100.64.0.30",
    origin="https://securechat.tailnet.ts.net",
)


def _b64(raw: bytes) -> str:
    """Encode like the BROWSER — base64url, no `=` pad (libsodium URLSAFE_NO_PADDING,
    `client/src/crypto/b64.ts`). The challenge verify path decodes with the wire
    helper, so the test must feed it the same dialect a browser sends."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _signing_pair():
    """Return (sign_sec, signPub_b64) for an account's PINNED Ed25519 key."""
    sk = SigningKey.generate()
    sign_pub_b64 = _b64(bytes(sk.verify_key))
    return sk, sign_pub_b64


def _sign_issued(store, session_id, sk):
    """Look up the issued challenge nonce and produce a detached signature over it."""
    ch = store.peek(session_id)
    sig = sk.sign(ch.nonce).signature
    return _b64(sig)


def test_prune_expired_drops_only_stale_challenges():
    # Finding 2 (challenge-store leak): an issued-but-never-answered challenge is
    # only dropped when its OWN session is later touched. A bulk `prune_expired`
    # lets the API sweep abandoned challenges so `_by_session` cannot grow without
    # bound. It must drop expired entries and keep live ones.
    store = ChallengeStore(ttl_s=100.0)
    # ttl_s is the public, non-fragile way to read the configured TTL.
    assert store.ttl_s == 100.0

    issued_at = time.time()
    store.issue("a", **BINDING)
    store.issue("b", **BINDING)
    # At issue time nothing is expired yet -> prune is a no-op.
    assert store.prune_expired(now=issued_at) == 0
    # Well past the TTL, both abandoned challenges are swept in one call.
    assert store.prune_expired(now=issued_at + 1000.0) == 2
    # Idempotent: a second sweep finds nothing.
    assert store.prune_expired(now=issued_at + 1000.0) == 0


def test_happy_path_verifies_with_pinned_key():
    sk, sign_pub_b64 = _signing_pair()
    store = ChallengeStore()
    sid = "session-aaa"
    store.issue(sid, **BINDING)

    signature_b64 = _sign_issued(store, sid, sk)
    assert (
        store.verify(sid, signature_b64, sign_pub_b64, **BINDING) is True
    )


def test_wrong_key_fails():
    sk, _ = _signing_pair()
    _, other_pub_b64 = _signing_pair()  # a DIFFERENT pinned key
    store = ChallengeStore()
    sid = "session-bbb"
    store.issue(sid, **BINDING)

    signature_b64 = _sign_issued(store, sid, sk)
    # Signature was made by `sk`, but we verify against an unrelated public key.
    assert (
        store.verify(sid, signature_b64, other_pub_b64, **BINDING) is False
    )


def test_replay_of_consumed_challenge_fails():
    sk, sign_pub_b64 = _signing_pair()
    store = ChallengeStore()
    sid = "session-ccc"
    store.issue(sid, **BINDING)

    signature_b64 = _sign_issued(store, sid, sk)
    # First use succeeds and consumes the single-use challenge.
    assert store.verify(sid, signature_b64, sign_pub_b64, **BINDING) is True

    # A second presentation of the same (now consumed) challenge must fail:
    # the nonce is gone, so there is nothing to verify against.
    with pytest.raises(ChallengeError):
        store.verify(sid, signature_b64, sign_pub_b64, **BINDING)


def test_expired_challenge_fails():
    sk, sign_pub_b64 = _signing_pair()
    store = ChallengeStore(ttl_s=0.05)
    sid = "session-ddd"
    store.issue(sid, **BINDING)
    signature_b64 = _sign_issued(store, sid, sk)

    time.sleep(0.1)  # let it age past the short TTL

    with pytest.raises(ChallengeError):
        store.verify(sid, signature_b64, sign_pub_b64, **BINDING)


def test_unknown_session_fails():
    sk, sign_pub_b64 = _signing_pair()
    store = ChallengeStore()
    # Nothing issued for this session id.
    with pytest.raises(ChallengeError):
        # We have to fabricate a signature; there is no issued nonce to sign,
        # so sign arbitrary bytes — verify must reject because no challenge exists.
        fake_sig = _b64(sk.sign(b"no-such-nonce").signature)
        store.verify("session-unknown", fake_sig, sign_pub_b64, **BINDING)


@pytest.mark.parametrize(
    "override",
    [
        {"src_ip": "100.99.99.99"},        # different source IP
        {"origin": "https://evil.example"},  # different origin
        {"login": "attacker@github"},        # different tailnet login
        {"user_id": "carol"},                # different account
    ],
)
def test_binding_mismatch_fails(override):
    sk, sign_pub_b64 = _signing_pair()
    store = ChallengeStore()
    sid = "session-eee"
    store.issue(sid, **BINDING)
    signature_b64 = _sign_issued(store, sid, sk)

    # The signature over the nonce is cryptographically valid, but the request
    # context no longer matches the binding the challenge was issued for.
    verify_binding = dict(BINDING)
    verify_binding.update(override)
    assert (
        store.verify(sid, signature_b64, sign_pub_b64, **verify_binding) is False
    )


def test_binding_mismatch_still_consumes_nothing_on_unknown_but_consumes_on_mismatch():
    # A binding mismatch must NOT silently let a later correct attempt reuse the
    # same nonce in a way that defeats single-use. We treat a mismatch as a failed
    # use of the (now consumed) challenge: a subsequent correct attempt fails too.
    sk, sign_pub_b64 = _signing_pair()
    store = ChallengeStore()
    sid = "session-fff"
    store.issue(sid, **BINDING)
    signature_b64 = _sign_issued(store, sid, sk)

    bad = dict(BINDING)
    bad["src_ip"] = "100.99.99.99"
    assert store.verify(sid, signature_b64, sign_pub_b64, **bad) is False

    # The challenge was consumed by the failed attempt; a correct retry fails.
    with pytest.raises(ChallengeError):
        store.verify(sid, signature_b64, sign_pub_b64, **BINDING)


def test_malformed_signature_or_pubkey_fails():
    _, sign_pub_b64 = _signing_pair()
    store = ChallengeStore()
    sid = "session-ggg"
    store.issue(sid, **BINDING)

    # Non-base64 / wrong-length material must fail (return False), never crash.
    assert store.verify(sid, "!!!not-base64!!!", sign_pub_b64, **BINDING) is False

    # Re-issue (previous attempt consumed the nonce) and test a bad public key.
    store.issue(sid, **BINDING)
    assert store.verify(sid, _b64(b"\x00" * 64), "not-a-valid-key", **BINDING) is False


def test_nonce_is_random_and_session_scoped():
    store = ChallengeStore()
    store.issue("s1", **BINDING)
    store.issue("s2", **BINDING)
    n1 = store.peek("s1").nonce
    n2 = store.peek("s2").nonce
    assert n1 != n2
    assert len(n1) >= 16  # high-entropy nonce


def test_issue_overwrites_prior_unused_challenge_for_same_session():
    sk, sign_pub_b64 = _signing_pair()
    store = ChallengeStore()
    sid = "session-hhh"
    store.issue(sid, **BINDING)
    first_nonce = store.peek(sid).nonce
    # Re-issuing for the same session replaces the old (unused) challenge.
    store.issue(sid, **BINDING)
    second_nonce = store.peek(sid).nonce
    assert first_nonce != second_nonce

    # A signature over the STALE first nonce must not verify against the new one.
    stale_sig = _b64(sk.sign(first_nonce).signature)
    assert store.verify(sid, stale_sig, sign_pub_b64, **BINDING) is False
