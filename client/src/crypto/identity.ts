// src/crypto/identity.ts
import { sodium } from "./sodium";
import { b64encode } from "./b64";
import type { Identity, PublicBundle } from "./types";

/** Generate a fresh identity. Call `await ready()` before this. */
export function generateIdentity(userId: string): Identity {
  const s = sodium();
  const box = s.crypto_box_keypair();
  const sign = s.crypto_sign_keypair();
  return {
    userId,
    boxPub: box.publicKey,
    boxSec: box.privateKey,
    signPub: sign.publicKey,
    signSec: sign.privateKey,
  };
}

/**
 * Stable key fingerprint (A5 / spec H2):
 *   keyId = b64encode(crypto_generichash(8, concat(signPub, boxPub)))
 * where concat is the 64-byte concatenation of signPub (32) then boxPub (32).
 */
export function computeKeyId(signPub: Uint8Array, boxPub: Uint8Array): string {
  const s = sodium();
  const concat = new Uint8Array(signPub.length + boxPub.length);
  concat.set(signPub, 0);
  concat.set(boxPub, signPub.length);
  return b64encode(s.crypto_generichash(8, concat));
}

/** The public half to publish to the server / pin with peers. */
export function toPublicBundle(id: Identity): PublicBundle {
  return {
    userId: id.userId,
    boxPub: b64encode(id.boxPub),
    signPub: b64encode(id.signPub),
    keyId: computeKeyId(id.signPub, id.boxPub),
  };
}
