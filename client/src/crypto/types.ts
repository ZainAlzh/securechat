// src/crypto/types.ts

/** Private + public key material held only in browser memory after unlock. */
export interface Identity {
  userId: string;
  boxPub: Uint8Array;   // X25519 public (encryption)
  boxSec: Uint8Array;   // X25519 secret
  signPub: Uint8Array;  // Ed25519 public (authenticity)
  signSec: Uint8Array;  // Ed25519 secret
}

/** The public half that is published to the server and pinned by peers. */
export interface PublicBundle {
  userId: string;
  boxPub: string;   // base64url
  signPub: string;  // base64url
  keyId: string;    // base64url; b64encode(crypto_generichash(8, concat(signPub, boxPub))) — A5/spec H2
}

/** Passphrase-wrapped private keys, stored server-side for roaming (server cannot open). */
export interface WrappedKeys {
  userId: string;
  kdfSalt: string;     // base64url
  kdfOps: number;      // Argon2id opslimit
  kdfMem: number;      // Argon2id memlimit (bytes)
  kdfAlg: number;      // Argon2id alg id
  nonce: string;       // base64url (secretbox nonce)
  ciphertext: string;  // base64url (secretbox of serialized private keys)
}

/** The signed, deterministic content of one message (everything binds to this). */
export interface MessagePayload {
  v: number;                 // algo/format version
  convId: string;
  msgId: string;
  senderId: string;
  senderKeyId: string;       // base64url keyId of the sender's pinned bundle — A5/spec H2
  recipientIds: string[];    // sorted
  recipientKeyIds: string[]; // base64url keyIds of recipients' pinned bundles — A5/spec H2
  timestamp: number;         // ms epoch, supplied by caller (NOT generated in crypto)
  seq: number;               // per-conversation, monotonically increasing
  prevHash: string;          // base64url hash of previous message's canonical bytes ("" for first)
  body: string;              // plaintext message text (UTF-8)
  attachment: AttachmentRef | null;
  /**
   * The msgId of the message this one replies to, or null when it is not a reply.
   * Lives INSIDE the signed canonical payload so the reply target is authentic +
   * tamper-evident (the relay cannot forge or alter it). VERSIONED + backward
   * compatible: a v1 payload has no replyTo segment in its canonical bytes (parsed
   * as null), so existing live messages decode/hash/verify byte-for-byte unchanged;
   * a v>=2 payload appends a presence-prefixed replyTo segment at the END of the
   * canonical layout (mirroring the attachment presence marker). The quoted TEXT is
   * NOT carried — it is rendered from the recipient's LOCAL decrypted history.
   */
  replyTo: string | null;
}

export interface AttachmentRef {
  blobId: string;
  key: string;     // base64url per-file key (real secret; travels inside the sealed payload — A4)
  nonce: string;   // base64url (real secret; travels inside the sealed payload — A4)
  hash: string;    // base64url BLAKE2b of ciphertext (bind to detect swap)
  size: number;    // ciphertext byte length
  mime: string;    // e.g. "image/jpeg" (rendered as image only; never as HTML/SVG)
  width: number;
  height: number;
}

/** What actually travels to the server: opaque ciphertext + signature. Server stores as-is. */
export interface Envelope {
  v: number;
  convId: string;
  msgId: string;
  senderId: string;
  senderKeyId: string;            // base64url keyId of sender's pinned bundle (carried for routing) — A5/spec H2
  seq: number;
  sealed: Record<string, string>; // userId -> base64url sealed copy of canonical payload bytes
  signature: string;              // base64url Ed25519 detached sig over canonical payload bytes
}
