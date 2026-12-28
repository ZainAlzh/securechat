"""Wire base64 — the single source of truth for on-the-wire base64 fields.

The browser client encodes/decodes EVERY wire base64 field with libsodium's
`URLSAFE_NO_PADDING` variant (`client/src/crypto/b64.ts`): the base64url alphabet
(`-` and `_` instead of `+` and `/`), with NO `=` padding. The server MUST speak
the byte-identical dialect at every wire site — otherwise real browser values are
rejected and server-produced values can't be decoded by the browser.

`encode_wire` mirrors libsodium's recipe exactly (urlsafe encode, strip pad).
`decode_wire` fails CLOSED (raises `WireB64Error`, a `ValueError` subclass) on
anything that is not valid base64url-no-padding — non-`str` input, the standard
alphabet's `+`/`/`, a stray `=`, or any character outside the base64url alphabet
— while tolerating a correct base64url string with or without its trailing pad.

Subclassing `ValueError` is deliberate: the crypto-verify and key-rotation paths
already wrap their decode in `except (ValueError, ...)` and fail closed, so
swapping the decoder in keeps that behavior with no other change.

Note: `base64.urlsafe_b64decode` does NOT validate its alphabet (it silently
DISCARDS non-alphabet bytes — e.g. "!!!!" -> b""). That is fail-OPEN, so we
validate the character set OURSELVES before decoding. We translate the base64url
alphabet to the standard one and decode with `validate=True`, which then enforces
that nothing outside the (standard) alphabet survived the translation.

Tiny, pure, no logging (this layer must never write secret-bearing bytes to logs).
"""

from __future__ import annotations

import base64
import binascii

__all__ = ["WireB64Error", "decode_wire", "encode_wire", "is_wire_b64"]


class WireB64Error(ValueError):
    """Malformed wire base64. Subclasses `ValueError` so existing fail-closed
    `except (ValueError, ...)` blocks catch it unchanged."""


# Translate the base64url alphabet (-_) to the standard alphabet (+/) so we can
# decode with `base64.b64decode(..., validate=True)`, which DOES reject any
# character outside the standard alphabet (unlike `urlsafe_b64decode`).
_URL_TO_STD = str.maketrans("-_", "+/")


def encode_wire(b: bytes) -> str:
    """Encode bytes to base64url with NO padding (libsodium URLSAFE_NO_PADDING)."""
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def decode_wire(s: str) -> bytes:
    """Decode a base64url string to bytes, failing CLOSED on anything that is not
    the CANONICAL base64url-no-padding encoding.

    Strictness (each is a real fail-open hole if skipped):
      * non-`str` -> reject.
      * ANY `=` -> reject (Finding F7). The client contract is libsodium
        URLSAFE_NO_PADDING (`client/src/crypto/b64.ts`): the browser NEVER emits a
        `=`. Accepting padded input was non-conformant slack and let a STANDARD-
        base64 value carrying `=` but no `+`/`/` (a real Ed25519 sig can do this)
        slip through the dialect guard. Rejecting every `=` (correct pad,
        over-pad, or mid-string) leaves exactly ONE accepted shape per byte string.
      * standard-base64 characters `+`/`/` -> reject (browser uses `-`/`_`).
      * any character outside the base64url alphabet -> reject (Python's
        `urlsafe_b64decode` silently DISCARDS them — fail-open — so we enforce it).
      * non-canonical pad-bit aliases (`AB`/`AC`… decode to the same byte as `AA`
        because the unused low bits are non-zero) -> reject, via a round-trip
        canonicality check, so each byte string has exactly ONE accepted encoding.
    """
    if not isinstance(s, str):
        raise WireB64Error("wire base64 must be a str")
    # Finding F7: the no-padding contract — any '=' (anywhere) is non-conformant.
    if "=" in s:
        raise WireB64Error("padding ('=') is not allowed in wire base64")
    # The browser uses the base64url alphabet; standard `+`/`/` must never appear.
    if "+" in s or "/" in s:
        raise WireB64Error("standard-base64 character in wire base64")
    # Re-add the canonical pad ONLY for the stdlib decoder (which requires it); the
    # input itself stays pad-free.
    expected_pad = (-len(s)) % 4
    std = s.translate(_URL_TO_STD)
    padded = std + "=" * expected_pad
    try:
        # validate=True rejects any character outside the (now-standard) alphabet,
        # closing the fail-open hole in urlsafe_b64decode.
        decoded = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise WireB64Error("invalid base64url") from exc
    # Canonicality: the unique encoding of `decoded` must equal the supplied input.
    # This rejects pad-bit aliases (non-zero unused bits) that decode to the same
    # bytes as a shorter canonical form.
    if encode_wire(decoded) != s:
        raise WireB64Error("non-canonical base64url encoding")
    return decoded


def is_wire_b64(s: object) -> bool:
    """True iff `s` is well-formed canonical base64url-no-padding — the SAME rule
    `decode_wire` enforces, as a non-raising predicate.

    Used to VALIDATE (never transform) opaque pass-through fields the server stores
    verbatim but never decodes — the wrapped-keys `kdfSalt` and secretbox `nonce`
    (`identity/init`, `identity/rotate`). The browser always emits libsodium
    URLSAFE_NO_PADDING for them, so a value that is not well-formed base64url is a
    malformed client request (-> 400) — caught WITHOUT changing the verbatim
    storage/return contract (the value is checked, not re-encoded). It reuses
    `decode_wire` so the alphabet / no-`=` / canonicality rules can never drift from
    the decoder's."""
    try:
        decode_wire(s)  # type: ignore[arg-type]  # non-str -> WireB64Error (False)
    except WireB64Error:
        return False
    return True
