// src/crypto/safety.ts
import { sodium } from "./sodium";
import { b64decode } from "./b64";
import type { PublicBundle } from "./types";

const enc = new TextEncoder();

/** Per-party fingerprint over userId + BOTH public keys, so any key swap changes the result. */
function fingerprint(p: PublicBundle): Uint8Array {
  const boxPub = b64decode(p.boxPub);
  const signPub = b64decode(p.signPub);
  if (boxPub.length !== 32 || signPub.length !== 32) {
    throw new Error("safetyNumber: public keys must be 32 bytes");
  }
  const parts = [enc.encode(p.userId), boxPub, signPub];
  let n = 0;
  for (const x of parts) n += x.length;
  const buf = new Uint8Array(n);
  let off = 0;
  for (const x of parts) {
    buf.set(x, off);
    off += x.length;
  }
  return sodium().crypto_generichash(32, buf);
}

/**
 * Order-independent 60-digit safety number for two parties — compared out of band (call/in person)
 * to defeat a server key-swap / MITM (spec C3). Bias-free (A10): the 60-byte digest is read in 12
 * groups of 5 bytes (40 bits), each taken mod 100000 and zero-padded to 5 digits, then grouped in 5s.
 */
export function safetyNumber(a: PublicBundle, b: PublicBundle): string {
  const s = sodium();
  const fa = fingerprint(a);
  const fb = fingerprint(b);
  // Sort the two fingerprints so the result is symmetric (same for safetyNumber(a,b) and (b,a)).
  const [lo, hi] = s.to_hex(fa) < s.to_hex(fb) ? [fa, fb] : [fb, fa];
  const combined = new Uint8Array(lo.length + hi.length);
  combined.set(lo, 0);
  combined.set(hi, lo.length);

  const digest = s.crypto_generichash(60, combined); // 60 bytes => 12 groups of 5 bytes
  const dv = new DataView(digest.buffer, digest.byteOffset, digest.byteLength);
  let digits = "";
  for (let i = 0; i < 60; i += 5) {
    // 40-bit big-endian unsigned int (within JS safe-integer range), unbiased mod 100000.
    const value = dv.getUint32(i, false) * 256 + digest[i + 4]!;
    digits += String(value % 100000).padStart(5, "0");
  }
  return digits.match(/.{1,5}/g)!.join(" ");
}
