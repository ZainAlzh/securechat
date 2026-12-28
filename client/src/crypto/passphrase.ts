// src/crypto/passphrase.ts
import { sodium } from "./sodium";
import { b64encode, b64decode } from "./b64";
import { WORDS } from "./wordlist";
import type { Identity, WrappedKeys } from "./types";

export interface KdfParams {
  ops: number;
  mem: number;
  alg: number;
}

/**
 * MODERATE Argon2id — strong but mobile-safe (NOT SENSITIVE, which can OOM phones).
 *
 * A3: this MUST be a function, not a module-load IIFE — libsodium's constants are
 * undefined before `await ready()`. Call `defaultKdf()` only after `ready()`.
 */
export function defaultKdf(): KdfParams {
  const s = sodium();
  return {
    ops: s.crypto_pwhash_OPSLIMIT_MODERATE,
    mem: s.crypto_pwhash_MEMLIMIT_MODERATE,
    alg: s.crypto_pwhash_ALG_ARGON2ID13,
  };
}

/** Generate an N-word diceware passphrase using a uniform CSPRNG word pick. */
export function generatePassphrase(words = 8): string {
  const s = sodium();
  const out: string[] = [];
  for (let i = 0; i < words; i++) {
    const idx = s.randombytes_uniform(WORDS.length); // unbiased
    out.push(WORDS[idx]!);
  }
  return out.join(" ");
}

function serializeSecrets(id: Identity): Uint8Array {
  // userId length + userId + boxSec(32) + signSec(64)
  const enc = new TextEncoder();
  const u = enc.encode(id.userId);
  const buf = new Uint8Array(2 + u.length + 32 + 64);
  const dv = new DataView(buf.buffer);
  dv.setUint16(0, u.length, false);
  buf.set(u, 2);
  buf.set(id.boxSec, 2 + u.length);
  buf.set(id.signSec, 2 + u.length + 32);
  return buf;
}

function deserializeSecrets(
  bytes: Uint8Array,
  pub: { boxPub: Uint8Array; signPub: Uint8Array },
): Identity {
  if (bytes.byteLength < 2 + 96) {
    throw new Error("deserializeIdentity: truncated secret payload");
  }
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const ulen = dv.getUint16(0, false);
  if (2 + ulen + 96 !== bytes.byteLength) {
    throw new Error("deserializeIdentity: payload length mismatch");
  }
  const dec = new TextDecoder();
  const userId = dec.decode(bytes.subarray(2, 2 + ulen));
  // Copy slices so callers can safely memzero the temporary decrypted buffer.
  const boxSec = bytes.slice(2 + ulen, 2 + ulen + 32);
  const signSec = bytes.slice(2 + ulen + 32, 2 + ulen + 96);
  return { userId, boxSec, signSec, boxPub: pub.boxPub, signPub: pub.signPub };
}

/**
 * Serialize a full Identity (public + private halves) into one flat byte blob:
 *   [boxPub(32) | signPub(32) | userIdLen(2) | userId | boxSec(32) | signSec(64)]
 * This is EXACTLY the plaintext `wrapPrivateKeys` encrypts (the `full` buffer), now
 * factored out so the device-bound quick-unlock layer (store/device_unlock.ts) wraps
 * the SAME audited byte format under the device key — one serialization, two wrappers.
 * The bytes are RAW SECRETS: only ever pass them straight into an encrypt; never store
 * or log them.
 */
export function serializeIdentity(id: Identity): Uint8Array {
  const plaintext = serializeSecrets(id);
  const pubPrefix = new Uint8Array(64);
  pubPrefix.set(id.boxPub, 0);
  pubPrefix.set(id.signPub, 32);
  const full = new Uint8Array(64 + plaintext.length);
  full.set(pubPrefix, 0);
  full.set(plaintext, 64);
  plaintext.fill(0);
  return full;
}

/**
 * Inverse of `serializeIdentity`: reconstruct the Identity from the flat blob produced
 * above (the bytes that come OUT of a successful decrypt). Pure parsing — it performs no
 * crypto and no auth; the caller must only feed it the output of an AUTHENTICATED open
 * (secretbox/AES-GCM), so a tampered ciphertext fails at the decrypt, never here.
 */
export function deserializeIdentity(full: Uint8Array): Identity {
  if (full.byteLength < 64 + 2 + 96) {
    throw new Error("deserializeIdentity: truncated identity blob");
  }
  const boxPub = full.slice(0, 32);
  const signPub = full.slice(32, 64);
  return deserializeSecrets(full.subarray(64), { boxPub, signPub });
}

export function deriveWrapKey(passphrase: string, salt: Uint8Array, kdf: KdfParams): Uint8Array {
  const s = sodium();
  return s.crypto_pwhash(
    s.crypto_secretbox_KEYBYTES,
    passphrase,
    salt,
    kdf.ops,
    kdf.mem,
    kdf.alg,
  );
}

export function wrapPrivateKeys(id: Identity, passphrase: string, kdf: KdfParams): WrappedKeys {
  const s = sodium();
  const salt = s.randombytes_buf(s.crypto_pwhash_SALTBYTES);
  const key = deriveWrapKey(passphrase, salt, kdf);
  const nonce = s.randombytes_buf(s.crypto_secretbox_NONCEBYTES);
  // store public halves alongside so unwrap can reconstruct the full Identity
  const full = serializeIdentity(id);
  try {
    const ciphertext = s.crypto_secretbox_easy(full, nonce, key);
    return {
      userId: id.userId,
      kdfSalt: b64encode(salt),
      kdfOps: kdf.ops,
      kdfMem: kdf.mem,
      kdfAlg: kdf.alg,
      nonce: b64encode(nonce),
      ciphertext: b64encode(ciphertext),
    };
  } finally {
    s.memzero(key);
    s.memzero(full);
  }
}

export function unwrapPrivateKeys(w: WrappedKeys, passphrase: string): Identity {
  const s = sodium();
  // A9: allowlist the server-supplied KDF params BEFORE the expensive crypto_pwhash.
  // A malicious server could otherwise DoS the client with a huge memlimit or NaN.
  if (w.kdfAlg !== s.crypto_pwhash_ALG_ARGON2ID13) {
    throw new Error("unwrapPrivateKeys: unsupported KDF algorithm");
  }
  if (!Number.isSafeInteger(w.kdfMem) || w.kdfMem < 8192 || w.kdfMem > 512 * 1024 * 1024) {
    throw new Error("unwrapPrivateKeys: KDF memlimit outside allowed bounds");
  }
  if (!Number.isSafeInteger(w.kdfOps) || w.kdfOps < 1 || w.kdfOps > 10) {
    throw new Error("unwrapPrivateKeys: KDF opslimit outside allowed bounds");
  }
  const key = deriveWrapKey(passphrase, b64decode(w.kdfSalt), {
    ops: w.kdfOps,
    mem: w.kdfMem,
    alg: w.kdfAlg,
  });
  let opened: Uint8Array | null = null;
  try {
    opened = s.crypto_secretbox_open_easy(b64decode(w.ciphertext), b64decode(w.nonce), key);
    // crypto_secretbox_open_easy throws on auth failure -> wrong passphrase fails closed
    return deserializeIdentity(opened);
  } finally {
    s.memzero(key);
    if (opened) s.memzero(opened);
  }
}
