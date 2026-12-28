"""Unit tests for the wire base64 layer (`securechat_server.wire_b64`).

The browser client encodes/decodes EVERY wire base64 field with libsodium's
`URLSAFE_NO_PADDING` variant (`client/src/crypto/b64.ts`): the base64url alphabet
(`-_`), NO `=` padding. The server MUST speak the exact same dialect at every wire
site, or real browser values are rejected and server-produced values can't be
decoded by the browser.

These tests pin that contract directly on the helper, independent of any route:
encode produces base64url-no-padding; decode is strict (fails CLOSED on standard
base64 `+`/`/`, on embedded `=`, on non-`str`, on junk) but tolerant of a correct
base64url string with or without trailing padding; the error type subclasses
`ValueError` so the existing fail-closed `except (ValueError, ...)` blocks catch it.
"""

from __future__ import annotations

import base64

import pytest

from securechat_server.wire_b64 import (
    WireB64Error,
    decode_wire,
    encode_wire,
    is_wire_b64,
)


# --- encode: base64url, no padding ----------------------------------------- #
def test_encode_uses_base64url_no_padding():
    # 0xFF 0xFE 0xFD -> standard "//79", base64url "__79" (no '=' even when the
    # standard form would pad). Proves alphabet (-_) AND padding stripping.
    raw = b"\xff\xfe\xfd"
    out = encode_wire(raw)
    assert out == "__79"
    assert "=" not in out
    assert "+" not in out and "/" not in out


def test_encode_matches_libsodium_recipe_for_many_lengths():
    # Mirror client/src/crypto/b64.ts exactly: urlsafe_b64encode then strip '='.
    for n in range(0, 130):
        raw = bytes((i * 7 + 3) & 0xFF for i in range(n))
        expected = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
        assert encode_wire(raw) == expected


def test_encode_empty():
    assert encode_wire(b"") == ""


# --- decode: STRICT base64url-no-padding (reject ANY '=') ------------------- #
def test_decode_accepts_no_padding():
    assert decode_wire("__79") == b"\xff\xfe\xfd"


def test_decode_rejects_any_padding(self_check=None):
    # Finding F7: the client contract is URLSAFE_NO_PADDING — the browser NEVER
    # sends a '='. Accepting padded input was non-conformant slack; reject ANY '='
    # (correct pad, over-pad, or mid-string) so there is exactly ONE accepted shape.
    for bad in ("__4=", "AA==", "__79=", "__79====", "====", "AA=", "__79==", "ab=c"):
        with pytest.raises(WireB64Error):
            decode_wire(bad)
    # The NO-PADDING forms of those same byte strings still decode fine.
    assert decode_wire("__4") == b"\xff\xfe"
    assert decode_wire("AA") == b"\x00"
    assert decode_wire("__79") == b"\xff\xfe\xfd"


def test_decode_rejects_noncanonical_pad_bit_aliases():
    # 'AB','AC',... decode to the SAME byte as canonical 'AA' (the unused low pad
    # bits are non-zero). A canonical-no-padding wire codec must reject these
    # non-canonical aliases so each byte string has exactly ONE valid encoding.
    for alias in ("AB", "AC", "AD", "AE", "AP", "A_"):
        with pytest.raises(WireB64Error):
            decode_wire(alias)
    # The canonical forms still decode fine.
    assert decode_wire("AA") == b"\x00"
    assert decode_wire("Aw") == b"\x03"


def test_decode_canonical_roundtrip_invariant():
    # The invariant that makes the codec dialect-strict AND canonical: for ANY
    # accepted input s, encode_wire(decode_wire(s)) must equal s EXACTLY. After
    # Finding F7 every accepted input is already pad-free, so the round-trip is the
    # identity (no '=' to strip). Padded forms are rejected (test above), not
    # normalized, and pad-bit aliases are rejected too.
    for s in ("__79", "__4", "AA", "Aw", ""):
        out = decode_wire(s)
        assert encode_wire(out) == s


def test_decode_accepts_base64url_alphabet():
    # 0xFB 0xEF 0xBE -> base64url "----"? No: pick bytes that yield '-' and '_'.
    raw = bytes([0xFB, 0xFF, 0xBF])  # -> "-_-_"-ish; just round-trip it.
    assert decode_wire(encode_wire(raw)) == raw
    # Explicit base64url-only characters must decode.
    assert decode_wire("-_-_") == base64.urlsafe_b64decode("-_-_")


def test_round_trip_random_lengths():
    for n in range(0, 200):
        raw = bytes((i * 13 + 5) & 0xFF for i in range(n))
        assert decode_wire(encode_wire(raw)) == raw


# --- decode: fail CLOSED on the wrong dialect / junk ----------------------- #
def test_decode_rejects_standard_base64_plus_slash():
    # Standard-base64 chars '+' and '/' are NOT in the base64url alphabet and
    # must be rejected (a browser would never send them).
    with pytest.raises(WireB64Error):
        decode_wire("//79")  # standard form of 0xFF 0xFE 0xFD
    with pytest.raises(WireB64Error):
        decode_wire("a+b/")


def test_decode_rejects_embedded_equals():
    # '=' anywhere but a correct trailing pad is malformed.
    with pytest.raises(WireB64Error):
        decode_wire("ab=c")


def test_decode_rejects_non_str():
    for bad in (None, b"__79", 123, ["__79"]):
        with pytest.raises(WireB64Error):
            decode_wire(bad)  # type: ignore[arg-type]


def test_decode_rejects_junk():
    for bad in ("!!!not-base64!!!", "@@@", "a b c", "\x00\x01"):
        with pytest.raises(WireB64Error):
            decode_wire(bad)


def test_wire_b64_error_is_valueerror():
    # CRITICAL: the existing fail-closed paths catch `(ValueError, ...)`; the typed
    # error MUST subclass ValueError so swapping the decoder keeps that behavior.
    assert issubclass(WireB64Error, ValueError)
    try:
        decode_wire("//79")
    except ValueError:
        pass
    else:  # pragma: no cover - the raise above guarantees this branch is unused
        raise AssertionError("decode_wire should raise a ValueError subclass")


def test_is_wire_b64_predicate_mirrors_decoder():
    """`is_wire_b64` is the non-raising twin of `decode_wire`: it is True for exactly
    the canonical base64url-no-padding strings the decoder accepts, and False for
    everything the decoder rejects — so the input-validation guard can never drift
    from the wire decoder's rule."""
    # Accepted: canonical base64url-no-padding of many byte lengths.
    for n in range(0, 33):
        s = encode_wire(b"\xa5" * n)
        assert is_wire_b64(s) is True
        assert decode_wire(s) == b"\xa5" * n  # parity with the decoder
    # Rejected: padding, wrong alphabet, non-canonical aliases, junk, non-str.
    for bad in (
        "AA==",          # padded (no-padding contract)
        "//79",          # standard-base64 '+'/'/'
        "Ab",            # non-canonical pad-bit alias of "AA"
        "!!!not!!!",     # junk outside the alphabet
        "a b c",         # whitespace
        None, b"AA", 123, ["AA"],  # non-str
    ):
        assert is_wire_b64(bad) is False
        with pytest.raises(WireB64Error):
            decode_wire(bad)  # type: ignore[arg-type]
