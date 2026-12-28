"""Ed25519 possession challenge for the SecureChat blind relay (Task 2.3).

Spec C2 / amendment B4. After a connecting peer is resolved to an account by
Tailscale identity (Task 2.2), we still require proof that the *browser* holds
the account's PINNED Ed25519 private key before any authenticated session is
granted. This is a possession proof — NOT an app password — so it never adds a
shared secret the server stores, and it stops a network-only attacker (or a
local process spoofing a source IP) who cannot sign with the user's key.

How it works (per session):
  1. The server `issue`s a random high-entropy nonce for a session id, bound to
     a TYPED struct: {userId, tailnet login, source IP, session id, origin,
     expiry} (amendment B4). The browser fetches the nonce over the
     challenge-issue endpoint (the only route auth does NOT gate — amendment B4).
  2. The browser signs the raw nonce bytes with its in-memory Ed25519 secret key
     (libsodium `crypto_sign_detached`) and submits the detached signature.
  3. The server `verify`s the detached signature against the account's PINNED
     public sign key AND re-checks the binding (userId / login / source IP /
     origin) matches what the challenge was issued for. On success the challenge
     is consumed (single-use); on any failure it is also consumed so a failed
     attempt cannot be retried against the same nonce.

Security discipline:
  * SINGLE-USE: a challenge is removed the moment it is verified — success OR
    failure — so a captured signature cannot be replayed.
  * SHORT TTL: an issued-but-unused challenge expires (default 120s) and then
    fails closed.
  * BINDING RE-CHECK: a cryptographically valid signature is rejected if the
    request's {userId, login, src_ip, origin} no longer matches the binding the
    challenge was issued under (amendment B4).
  * FAIL CLOSED: unknown / expired / consumed sessions raise ChallengeError.
    Malformed signature/key material or a bad signature return False — never an
    exception that could leak detail or crash a route.
  * NO SECRETS STORED OR LOGGED: only the random nonce + the public binding live
    in memory; no private key, signature, or passphrase is ever retained. This
    module logs nothing.
  * Verification uses libsodium via pynacl (`nacl.signing.VerifyKey.verify`,
    i.e. `crypto_sign_verify_detached`) — no hand-rolled crypto.
"""

from __future__ import annotations

import secrets
import threading
import time
from dataclasses import dataclass, field

from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

from .wire_b64 import decode_wire

__all__ = ["DEFAULT_TTL_S", "NONCE_BYTES", "Challenge", "ChallengeError", "ChallengeStore"]

# A long, unguessable nonce; 32 bytes = 256 bits of entropy.
NONCE_BYTES = 32

# How long an issued-but-unused challenge stays valid before it fails closed.
DEFAULT_TTL_S = 120.0


class ChallengeError(Exception):
    """Raised when there is no usable challenge for a session.

    Covers unknown session ids, already-consumed (replayed) challenges, and
    expired challenges. Deliberately carries no detail that distinguishes the
    cause; the API/WS layer (Tasks 2.5/2.7) maps it to a generic auth failure.
    A *wrong* signature or *binding mismatch* is NOT this — those return False so
    the caller can treat "no challenge to use" and "challenge used, proof bad"
    distinctly while still failing the request either way.
    """


@dataclass(frozen=True)
class Challenge:
    """The typed, bound challenge a session must answer (amendment B4).

    `nonce` is the raw random bytes the browser signs. The binding fields are the
    request context the challenge is tied to; `verify` re-checks them. `expiry`
    is an absolute monotonic-ish wall-clock deadline (seconds since epoch).
    """

    session_id: str
    nonce: bytes
    user_id: str
    login: str
    src_ip: str
    origin: str
    expiry: float = field()

    def is_expired(self, now: float | None = None) -> bool:
        return (time.time() if now is None else now) >= self.expiry

    def binding_matches(
        self, *, user_id: str, login: str, src_ip: str, origin: str
    ) -> bool:
        """True only if every bound field equals what the challenge was issued for."""
        return (
            self.user_id == user_id
            and self.login == login
            and self.src_ip == src_ip
            and self.origin == origin
        )


class ChallengeStore:
    """In-memory, per-session, single-use Ed25519 challenge store.

    Not persisted: challenges are short-lived and process-local by design (a
    restart simply forces a re-challenge). One outstanding challenge per session
    id; re-issuing replaces any prior unused one.
    """

    def __init__(self, ttl_s: float = DEFAULT_TTL_S):
        self._ttl_s = float(ttl_s)
        self._by_session: dict[str, Challenge] = {}
        # The API drives this store from the SYNC route threadpool (issue/verify/prune
        # run concurrently across threads). This lock makes the single-use CLAIM atomic
        # — without it two concurrent /auth/verify for one session could both read the
        # live challenge before either pops it, so both verify (single-use violation).
        # Held ONLY around the small dict critical sections (get/expiry/pop), NEVER
        # across the CPU signature verification, and never nested — so it cannot stall
        # or deadlock the auth path.
        self._lock = threading.Lock()

    @property
    def ttl_s(self) -> float:
        """The configured challenge TTL (seconds). Public so callers don't have to
        reach into the private `_ttl_s` field."""
        return self._ttl_s

    # -- bulk eviction ---------------------------------------------------------
    def prune_expired(self, now: float | None = None) -> int:
        """Drop every expired challenge in one sweep; return how many were removed.

        Per-session `peek`/`verify` already lazily drop a stale entry when that
        session is touched, but an issued-but-never-answered challenge would
        otherwise linger forever and let `_by_session` grow without bound. The API
        calls this on each challenge issue so abandoned challenges cannot
        accumulate (Finding 2). `now` is injectable for deterministic tests.
        """
        when = time.time() if now is None else now
        # Under the lock so the sweep is atomic w.r.t. concurrent issue/verify on other
        # threadpool workers (also avoids 'dict changed size during iteration').
        with self._lock:
            stale = [sid for sid, ch in list(self._by_session.items()) if ch.is_expired(when)]
            for sid in stale:
                self._by_session.pop(sid, None)
        return len(stale)

    # -- issue -----------------------------------------------------------------
    def issue(
        self,
        session_id: str,
        *,
        user_id: str,
        login: str,
        src_ip: str,
        origin: str,
    ) -> Challenge:
        """Mint a fresh random challenge for `session_id`, bound to the context.

        Returns the Challenge so the caller can hand the base64 nonce to the
        client. Replaces any existing challenge for the same session id.
        """
        nonce = secrets.token_bytes(NONCE_BYTES)
        ch = Challenge(
            session_id=session_id,
            nonce=nonce,
            user_id=user_id,
            login=login,
            src_ip=src_ip,
            origin=origin,
            expiry=time.time() + self._ttl_s,
        )
        with self._lock:
            self._by_session[session_id] = ch
        return ch

    # -- introspection (no consumption) ---------------------------------------
    def peek(self, session_id: str) -> Challenge:
        """Return the outstanding challenge WITHOUT consuming it.

        Used by the issue endpoint to read back the nonce it just minted (and by
        tests). Raises ChallengeError if there is no live challenge (unknown or
        expired). Does NOT consume — only `verify` consumes.
        """
        with self._lock:
            ch = self._by_session.get(session_id)
            if ch is None:
                raise ChallengeError("no challenge for session")
            if ch.is_expired():
                # Lazily drop the stale entry; treat as absent.
                self._by_session.pop(session_id, None)
                raise ChallengeError("challenge expired")
            return ch

    # -- verify ----------------------------------------------------------------
    def verify(
        self,
        session_id: str,
        signature_b64: str,
        sign_pub_b64: str,
        *,
        user_id: str,
        login: str,
        src_ip: str,
        origin: str,
    ) -> bool:
        """Verify a detached Ed25519 signature over the issued nonce.

        Returns True ONLY when:
          * a live (un-consumed, un-expired) challenge exists for `session_id`,
          * the request binding {user_id, login, src_ip, origin} matches the one
            the challenge was issued under (amendment B4), and
          * `signature_b64` is a valid detached Ed25519 signature over the nonce
            by the account's PINNED public key `sign_pub_b64`.

        The challenge is consumed (single-use) on ANY outcome where a live
        challenge was found — success, binding mismatch, or bad signature — so a
        failed attempt cannot be retried against the same nonce.

        Raises ChallengeError when there is no live challenge to use (unknown /
        already consumed / expired session). Returns False (never raises) for a
        binding mismatch or any bad/malformed signature or public-key material.
        """
        # ATOMIC single-use CLAIM (under the lock): exactly ONE concurrent verify may
        # consume a given session's live challenge — the loser sees it already gone and
        # gets "no challenge for session". Without this, two concurrent /auth/verify for
        # one session could both read `ch` before either pops, so both would verify
        # (single-use violation). The CPU signature check below runs OUTSIDE the lock.
        with self._lock:
            ch = self._by_session.get(session_id)
            if ch is None:
                raise ChallengeError("no challenge for session")
            if ch.is_expired():
                self._by_session.pop(session_id, None)
                raise ChallengeError("challenge expired")
            # Consume now: a live challenge is single-use regardless of outcome.
            self._by_session.pop(session_id, None)

        # Re-check the typed binding (amendment B4). A valid signature is useless
        # if the request context drifted from what we issued the challenge for.
        if not ch.binding_matches(
            user_id=user_id, login=login, src_ip=src_ip, origin=origin
        ):
            return False

        # Decode the caller-supplied material. These come from the browser / a
        # stored client bundle = base64url-no-padding (libsodium URLSAFE_NO_PADDING,
        # see client/src/crypto/b64.ts), so decode with the wire helper. Bad
        # base64 / wrong length must fail closed as False, not raise (these are
        # attacker-controlled inputs); `WireB64Error` subclasses `ValueError`, so
        # the existing fail-closed except still catches it.
        try:
            sig = decode_wire(signature_b64)
            pub = decode_wire(sign_pub_b64)
        except ValueError:
            # decode_wire raises WireB64Error (a ValueError subclass) on bad
            # base64url / wrong length — attacker-controlled input fails closed.
            return False

        try:
            verify_key = VerifyKey(pub)
        except Exception:
            return False

        try:
            # crypto_sign_verify_detached: returns the message on success, raises
            # BadSignatureError on a bad signature (ValueError on a wrong-length
            # signature). We compare the returned message to the nonce as a
            # belt-and-suspenders check that it verified the exact bytes.
            verified = verify_key.verify(ch.nonce, sig)
        except (BadSignatureError, ValueError):
            return False

        return verified == ch.nonce
