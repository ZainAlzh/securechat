// src/crypto/attachment.ts
import { sodium } from "./sodium";
import { b64encode, b64decode } from "./b64";

export interface EncryptedAttachment {
  ciphertext: Uint8Array;
  key: string; // base64url per-file key
  nonce: string; // base64url
  hash: string; // base64url BLAKE2b of ciphertext (bind to detect swap)
  size: number; // ciphertext length
}

/**
 * Encrypt one image blob with a one-shot XChaCha20-Poly1305 AEAD (spec L1) under a fresh random
 * per-file key + nonce (never reused). Returns the ciphertext plus its BLAKE2b hash so the message
 * layer can bind it and detect a swapped/replayed blob (spec H7).
 */
export function encryptAttachment(bytes: Uint8Array): EncryptedAttachment {
  const s = sodium();
  const key = s.crypto_aead_xchacha20poly1305_ietf_keygen();
  const nonce = s.randombytes_buf(s.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
  const ciphertext = s.crypto_aead_xchacha20poly1305_ietf_encrypt(bytes, null, null, nonce, key);
  const hash = s.crypto_generichash(32, ciphertext);
  return {
    ciphertext,
    key: b64encode(key),
    nonce: b64encode(nonce),
    hash: b64encode(hash),
    size: ciphertext.length,
  };
}

/**
 * Verify the ciphertext hash binding FIRST (detects a blob swap even before decryption), then
 * authenticated-decrypt. Throws on any mismatch (fail closed).
 */
export function decryptAttachment(
  ciphertext: Uint8Array,
  key: string,
  nonce: string,
  expectHash: string,
): Uint8Array {
  const s = sodium();
  const actual = b64encode(s.crypto_generichash(32, ciphertext));
  if (actual !== expectHash) {
    throw new Error("decryptAttachment: hash mismatch (blob swapped/corrupted)");
  }
  return s.crypto_aead_xchacha20poly1305_ietf_decrypt(null, ciphertext, null, b64decode(nonce), b64decode(key));
}
