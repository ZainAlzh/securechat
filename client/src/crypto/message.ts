// src/crypto/message.ts
import { sodium } from "./sodium";
import { b64encode, b64decode } from "./b64";
import { canonicalBytes } from "./canonical";
import type { Identity, PublicBundle, Envelope, MessagePayload, AttachmentRef } from "./types";

/** Mandatory binding context the caller already knows (A6 / spec H5). */
export interface ExpectedContext {
  convId: string;
  senderId: string;
  recipientIds: string[];
  /**
   * The locally-derived keyIds of the expected recipients (spec H5/C3). The relay is
   * untrusted: a message addressed to the right userIds but a DIFFERENT pinned key
   * (e.g. a swapped/forged recipient bundle) must fail closed, same as recipientIds.
   * This is ADDITIVE verification on the already-parsed, already-signed payload field
   * — it does NOT change the wire encoding (canonicalBytes is untouched).
   */
  recipientKeyIds: string[];
}

/**
 * Encrypt one payload to every recipient (the sender is included as a recipient so they can re-read
 * from any device) and sign it with the sender's Ed25519 key.
 *
 * Construction (resolves spec H2): crypto_box_seal of the canonical payload bytes to each recipient's
 * X25519 public key, plus ONE detached Ed25519 signature by the sender over the same canonical bytes.
 */
export function encryptMessage(
  payload: MessagePayload,
  sender: Identity,
  recipients: PublicBundle[],
): Envelope {
  const s = sodium();
  const canon = canonicalBytes(payload);
  const signature = s.crypto_sign_detached(canon, sender.signSec);
  const sealed: Record<string, string> = {};
  for (const r of recipients) {
    sealed[r.userId] = b64encode(s.crypto_box_seal(canon, b64decode(r.boxPub)));
  }
  return {
    v: payload.v,
    convId: payload.convId,
    msgId: payload.msgId,
    senderId: payload.senderId,
    senderKeyId: payload.senderKeyId,
    seq: payload.seq,
    sealed,
    signature: b64encode(signature),
  };
}

/**
 * Open + authenticate + bind, then return the payload. Throws on ANY failure (fail closed):
 * seal-open, signature verification against the PINNED sender key, canonical re-encode binding,
 * sender identity + keyId match, envelope/payload header agreement, and the mandatory caller context.
 */
export function decryptMessage(
  env: Envelope,
  me: Identity,
  senderPinned: PublicBundle,
  expected: ExpectedContext,
): MessagePayload {
  const s = sodium();

  const mySealed = env.sealed[me.userId];
  if (!mySealed) throw new Error("decryptMessage: no sealed copy for this user");
  // crypto_box_seal_open throws on a corrupted/foreign ciphertext → tamper + cross-DM fail closed.
  const canon = s.crypto_box_seal_open(b64decode(mySealed), me.boxPub, me.boxSec);

  // Authenticity: the detached signature must verify against the PINNED sender Ed25519 key.
  const ok = s.crypto_sign_verify_detached(b64decode(env.signature), canon, b64decode(senderPinned.signPub));
  if (!ok) throw new Error("decryptMessage: signature verification failed");

  const payload = parsePayload(canon);

  // Binding: the recovered payload must re-encode to exactly the signed bytes (no field smuggling).
  if (b64encode(canonicalBytes(payload)) !== b64encode(canon)) {
    throw new Error("decryptMessage: payload binding mismatch");
  }

  // Sender authenticity: signed identity + key fingerprint must equal the pinned bundle (A5).
  if (payload.senderId !== senderPinned.userId) throw new Error("decryptMessage: sender mismatch");
  if (payload.senderKeyId !== senderPinned.keyId) throw new Error("decryptMessage: sender keyId mismatch");

  // Envelope header must agree with the signed payload (server cannot lie about routing fields).
  if (
    payload.senderId !== env.senderId ||
    payload.senderKeyId !== env.senderKeyId ||
    payload.convId !== env.convId ||
    payload.msgId !== env.msgId ||
    payload.seq !== env.seq
  ) {
    throw new Error("decryptMessage: envelope/payload mismatch");
  }

  // Mandatory caller-context binding (A6 / spec H5).
  if (payload.convId !== expected.convId) throw new Error("decryptMessage: convId context mismatch");
  if (payload.senderId !== expected.senderId) throw new Error("decryptMessage: senderId context mismatch");
  if (!sameSet(payload.recipientIds, expected.recipientIds)) {
    throw new Error("decryptMessage: recipientIds context mismatch");
  }
  // Bind the (recipientId, recipientKeyId) PAIRS, not just the two sets independently
  // (Codex review / spec H5/C3): a set-only check would pass a message whose key set is
  // right but paired to the WRONG users. recipientIds/recipientKeyIds are positionally
  // paired in the canonical payload, and the messages store builds the expected arrays
  // paired by userId, so comparing zipped pairs is the correct, order-independent bind.
  if (!samePairSet(payload.recipientIds, payload.recipientKeyIds, expected.recipientIds, expected.recipientKeyIds)) {
    throw new Error("decryptMessage: recipientKeyIds context mismatch");
  }

  return payload;
}

/**
 * Read ONLY the recipient (id, keyId) pairs from an envelope's payload — AFTER opening the
 * caller's own sealed copy AND verifying the detached signature against the PINNED sender
 * key. It establishes authenticity (so an attacker/relay cannot make the caller parse an
 * unsigned/forged blob) but deliberately performs NONE of the binding / context checks
 * (those are `decryptMessage`'s job). Its single purpose is to let the messages store learn
 * which key EPOCH a message was addressed under so it can build the correct expected
 * `recipientKeyIds` for the FULL, fail-closed `decryptMessage` call (key epochs / spec C3).
 * Because the result is only used to construct expected context that `decryptMessage` then
 * re-verifies against the caller's TRUSTED bundles, a lying (but validly-signed) payload
 * cannot widen trust: it can only name keys; whether those keys are trusted is decided by
 * the caller + `decryptMessage`. Throws (fail closed) if there is no sealed copy for `me`,
 * the ciphertext does not open, or the signature does not verify against `senderPinned` —
 * matching `decryptMessage`'s seal+signature ordering so no unsigned work is wasted.
 */
export function peekRecipients(
  env: Envelope,
  me: Identity,
  senderPinned: PublicBundle,
): { recipientIds: string[]; recipientKeyIds: string[] } {
  const s = sodium();
  const mySealed = env.sealed[me.userId];
  if (!mySealed) throw new Error("peekRecipients: no sealed copy for this user");
  const canon = s.crypto_box_seal_open(b64decode(mySealed), me.boxPub, me.boxSec);
  // Authenticate BEFORE parsing — same order as decryptMessage, so a forged/foreign blob
  // never reaches parsePayload (no unsigned parsing work for a malicious relay to trigger).
  const ok = s.crypto_sign_verify_detached(
    b64decode(env.signature),
    canon,
    b64decode(senderPinned.signPub),
  );
  if (!ok) throw new Error("peekRecipients: signature verification failed");
  const payload = parsePayload(canon);
  return { recipientIds: payload.recipientIds, recipientKeyIds: payload.recipientKeyIds };
}

function sameSet(a: string[], b: string[]): boolean {
  if (a.length !== b.length) return false;
  const sa = [...a].sort();
  const sb = [...b].sort();
  return sa.every((x, i) => x === sb[i]);
}

/**
 * Compare the (id, keyId) PAIRS of two parallel-array recipient lists, order-independent.
 * Fails closed if the two arrays differ in length (a malformed payload). Pairs are joined
 * with a NUL separator that cannot appear in a base64url keyId / userId, so distinct pairs
 * never collide into the same key.
 */
function samePairSet(
  aIds: string[],
  aKeyIds: string[],
  bIds: string[],
  bKeyIds: string[],
): boolean {
  if (aIds.length !== aKeyIds.length || bIds.length !== bKeyIds.length) return false;
  if (aIds.length !== bIds.length) return false;
  const PAIR_SEP = "\x00"; // NUL — cannot appear in a userId or base64url keyId
  const pair = (ids: string[], keyIds: string[]): string[] =>
    ids.map((id, i) => `${id}${PAIR_SEP}${keyIds[i]}`).sort();
  const pa = pair(aIds, aKeyIds);
  const pb = pair(bIds, bKeyIds);
  return pa.every((x, i) => x === pb[i]);
}

/** Exact inverse of canonical.ts `canonicalBytes` (same field order + length/count prefixing). */
function parsePayload(canon: Uint8Array): MessagePayload {
  const dv = new DataView(canon.buffer, canon.byteOffset, canon.byteLength);
  const dec = new TextDecoder();
  let off = 0;

  const nextField = (): string => {
    if (off + 4 > canon.length) throw new Error("parsePayload: truncated field length");
    const len = dv.getUint32(off, false);
    off += 4;
    if (off + len > canon.length) throw new Error("parsePayload: truncated field body");
    const str = dec.decode(canon.subarray(off, off + len));
    off += len;
    return str;
  };
  const nextCount = (): number => {
    if (off + 4 > canon.length) throw new Error("parsePayload: truncated array count");
    const n = dv.getUint32(off, false);
    off += 4;
    if (n * 4 > canon.length - off) throw new Error("parsePayload: array count exceeds remaining bytes");
    return n;
  };
  const nextStringArray = (): string[] => {
    const n = nextCount();
    const arr: string[] = [];
    for (let i = 0; i < n; i++) arr.push(nextField());
    return arr;
  };

  const header = nextField(); // "securechat.msg.vN"
  if (!header.startsWith("securechat.msg.v")) {
    throw new Error("parsePayload: invalid version header");
  }
  const v = Number(header.slice("securechat.msg.v".length));
  if (!Number.isSafeInteger(v) || v < 1) {
    throw new Error("parsePayload: invalid protocol version");
  }
  const convId = nextField();
  const msgId = nextField();
  const senderId = nextField();
  const senderKeyId = nextField();
  const recipientIds = nextStringArray();
  const recipientKeyIds = nextStringArray();
  const timestamp = Number(nextField());
  const seq = Number(nextField());
  const prevHash = nextField();
  const body = nextField();

  if (off >= canon.length) throw new Error("parsePayload: missing attachment presence marker");
  const presence = canon[off];
  off += 1;
  let attachment: AttachmentRef | null = null;
  if (presence === 1) {
    const blobId = nextField();
    const key = nextField();
    const nonce = nextField();
    const hash = nextField();
    const size = Number(nextField());
    const mime = nextField();
    const width = Number(nextField());
    const height = Number(nextField());
    attachment = { blobId, key, nonce, hash, size, mime, width, height };
  } else if (presence !== 0) {
    throw new Error("parsePayload: invalid attachment presence marker");
  }

  let replyTo: string | null = null;
  if (v >= 2) {
    if (off >= canon.length) throw new Error("parsePayload: missing replyTo presence marker");
    const rp = canon[off];
    off += 1;
    if (rp === 1) {
      replyTo = nextField();
    } else if (rp !== 0) {
      throw new Error("parsePayload: invalid replyTo presence marker");
    }
  }

  if (off !== canon.length) {
    throw new Error("parsePayload: trailing bytes after canonical payload");
  }

  return {
    v,
    convId,
    msgId,
    senderId,
    senderKeyId,
    recipientIds,
    recipientKeyIds,
    timestamp,
    seq,
    prevHash,
    body,
    attachment,
    replyTo,
  };
}
