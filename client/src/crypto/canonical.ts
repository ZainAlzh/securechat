// src/crypto/canonical.ts
import { sodium } from "./sodium";
import { b64encode } from "./b64";
import type { MessagePayload } from "./types";

const enc = new TextEncoder();

/** uint32 big-endian length prefix + UTF-8 bytes (delimiter-free, unambiguously parseable). */
function field(parts: Uint8Array[], s: string): void {
  const b = enc.encode(s);
  const len = new Uint8Array(4);
  new DataView(len.buffer).setUint32(0, b.length, false);
  parts.push(len, b);
}

/** uint32 big-endian count (no payload). Precedes a length-prefixed string array. */
function count(parts: Uint8Array[], n: number): void {
  const c = new Uint8Array(4);
  new DataView(c.buffer).setUint32(0, n, false);
  parts.push(c);
}

/** A8: count + per-element length-prefix (NO join delimiter). */
function stringArray(parts: Uint8Array[], xs: readonly string[]): void {
  count(parts, xs.length);
  for (const x of xs) field(parts, x);
}

/**
 * Deterministic, versioned, length-prefixed encoding. The ONE thing signed/verified.
 *
 * Delimiter-free (A8): every variable-length field is uint32-length-prefixed and every list is
 * uint32-count-prefixed, so IDs/MIME/blobId/keys containing any character (',', '|', NULs, …) cannot
 * cause parser drift. Binds senderKeyId + recipientKeyIds (A5) and, when present, the attachment's
 * key + nonce (A4). The byte layout is designed so Task 7's parsePayload is an exact inverse.
 */
export function canonicalBytes(p: MessagePayload): Uint8Array {
  // A8: reject empty or duplicate recipient sets (would otherwise seal to nobody / ambiguous binding).
  if (p.recipientIds.length === 0) {
    throw new Error("canonicalBytes: recipientIds must not be empty");
  }
  if (new Set(p.recipientIds).size !== p.recipientIds.length) {
    throw new Error("canonicalBytes: recipientIds must not contain duplicates");
  }
  // A5: the per-recipient keyId list must pair 1:1 with recipientIds. The decrypt side
  // already re-encodes + byte-compares (so a mismatch fails closed there), but reject it
  // at ENCODE time too — fail fast on a mis-built payload rather than sealing an
  // ambiguous (recipientId, keyId) binding that only surfaces on the peer's verify.
  if (p.recipientKeyIds.length !== p.recipientIds.length) {
    throw new Error("canonicalBytes: recipientKeyIds must pair 1:1 with recipientIds");
  }

  const parts: Uint8Array[] = [];
  field(parts, "securechat.msg.v" + p.v);
  field(parts, p.convId);
  field(parts, p.msgId);
  field(parts, p.senderId);
  field(parts, p.senderKeyId);                 // A5
  stringArray(parts, p.recipientIds);          // A8: count + length-prefixed (NOT join)
  stringArray(parts, p.recipientKeyIds);       // A5: same count + length-prefixed scheme
  field(parts, String(p.timestamp));
  field(parts, String(p.seq));
  field(parts, p.prevHash);
  field(parts, p.body);
  if (p.attachment) {
    const a = p.attachment;
    parts.push(new Uint8Array([1])); // presence marker (1 = attachment present)
    field(parts, a.blobId);          // A4/A8: each subfield length-prefixed (NOT "|".join)
    field(parts, a.key);             // A4: real secret bound (sealed-to-recipients only)
    field(parts, a.nonce);           // A4: real secret bound
    field(parts, a.hash);
    field(parts, String(a.size));
    field(parts, a.mime);
    field(parts, String(a.width));
    field(parts, String(a.height));
  } else {
    parts.push(new Uint8Array([0])); // presence marker (0 = no attachment)
  }

  // VERSIONED, BACKWARD-COMPATIBLE replyTo segment (appended at the END of the layout).
  // A v1 payload encodes EXACTLY as before — NO replyTo bytes — so its hash/signature are
  // byte-for-byte unchanged and every pre-existing live message still decrypts/binds. A
  // v>=2 payload appends a 1-byte presence marker (mirroring the attachment marker) and,
  // when present, the length-prefixed replyTo msgId. The marker is REQUIRED for v>=2 so
  // parsePayload's inverse is unambiguous (replyTo null vs "" are distinct: 0 vs 1+len-0).
  if (p.v >= 2) {
    if (p.replyTo !== null) {
      parts.push(new Uint8Array([1])); // presence marker (1 = replyTo present)
      field(parts, p.replyTo);         // the quoted message's msgId (bound + tamper-evident)
    } else {
      parts.push(new Uint8Array([0])); // presence marker (0 = no replyTo)
    }
  }

  let total = 0;
  for (const part of parts) total += part.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const part of parts) {
    out.set(part, off);
    off += part.length;
  }
  return out;
}

/** BLAKE2b hash of the canonical bytes, base64url — used as prevHash and tamper key. */
export function payloadHash(p: MessagePayload): string {
  return b64encode(sodium().crypto_generichash(32, canonicalBytes(p)));
}
