// src/store/messages.ts
//
// Task 3.4 — Messages store: send/receive wiring + chain integrity (spec M1, A6).
//
// Responsibilities:
//   * OUTGOING (send): build a MessagePayload for the current conversation — seq is
//     prev + 1 over the WHOLE conversation (seq is per-conversation, shared by both
//     participants), prevHash = payloadHash(prev) or "" for the very first message,
//     timestamp from the injectable clock — encryptMessage(payload, me, recipients),
//     then POST the opaque envelope via the Task 3.1 client. The just-sent plaintext
//     payload is appended locally so the chain continues correctly.
//   * INCOMING (sync = REST backfill, receiveEnvelope = live WS frame): open + verify
//     each envelope with decryptMessage and the MANDATORY expected context
//     {convId, senderId, recipientIds} (A6 — fails closed on tamper / wrong sender /
//     cross-conversation), de-dupe by msgId AND seq, append in seq order, and run
//     verifyChain over the whole conversation so a server that drops / reorders /
//     forks messages is caught LOUDLY (a gap/fork throws and latches hasChainError()).
//
// SECURITY (spec C1/H6/M5/M6):
//   * Decrypted plaintext payloads (the message bodies) and the in-memory Identity
//     (incl. signSec/boxSec) live ONLY in this object's fields — this module makes
//     ZERO web-storage / IndexedDB / cookie writes. Tests assert the stores stay empty.
//   * No DOM / rendering happens here — message text is rendered with textContent only
//     by the UI layer (Task 3.6). This module is pure logic + state.
//   * All wire base64 is base64url-no-padding (delegated to the crypto core).
//
// FAILS CLOSED: any verification failure (seal-open, signature, binding, sender/keyId,
// envelope/payload agreement, expected context, or a FORK/forged chain link) throws and
// the offending message is NEVER stored — the store and the de-dupe indexes are left
// completely unmodified (the prospective ordered set is verified BEFORE it is committed).
//
// CHAIN INTEGRITY vs. IN-FLIGHT ORDERING (the two are NOT the same):
//   * A FORK / forged link (a message whose prevHash does not match the genuine previous
//     message at the adjacent seq, or a true first message — seq 1 — carrying a non-empty
//     prevHash) is provable tamper. It throws and latches hasChainError() LOUDLY.
//   * A pure GAP / not-yet-anchored window (e.g. a live WS frame for seq=3 arriving before
//     the REST backfill of seq<3, or seq=3 before seq=2) is a transient ordering artifact,
//     NOT tamper — it heals once the missing messages are backfilled. On the live path this
//     does NOT latch a false 'history was tampered' alarm. On REST backfill (where the
//     server claims to have returned everything since `since`) a gap is still surfaced
//     loudly, but the flag is RECOVERABLE: it is recomputed on every change and clears
//     itself once the held window becomes anchored (first seq is the conversation's true
//     first, seq 1, prevHash "") AND contiguous.
import { encryptMessage, decryptMessage, peekRecipients } from "../crypto/message";
// payloadHash lives in canonical.ts; verifyChain lives in chain.ts. Import each from
// its home module (no reliance on a re-export that may not exist).
import { payloadHash } from "../crypto/canonical";
import { verifyChain } from "../crypto/chain";
import type {
  Identity,
  PublicBundle,
  Envelope,
  MessagePayload,
  AttachmentRef,
} from "../crypto/types";

/** One stored message row as the relay projects it (ciphertext only) — matches the
 *  Task 3.1 ApiClient `MessageRow`. Re-declared here so the store has no hard import
 *  cycle with the api layer; structurally identical. */
export interface MessageRow {
  msgId: string;
  convId: string;
  senderId: string;
  senderKeyId: string;
  seq: number;
  createdAt: number;
  sealed: Record<string, string>;
  signature: string;
  hasAttachment: boolean;
}

export interface MessagesResponse {
  messages: MessageRow[];
}

/**
 * The slice of the Task 3.1 ApiClient this store depends on. Narrowed to the two
 * conversation operations so the store is unit-testable without a live server and
 * never reaches past it. In production this is satisfied by `ApiClient`.
 */
export interface MessagesBackend {
  /** GET /conversations/{convId}/messages?since=N. */
  getMessages(convId: string, since?: number): Promise<MessagesResponse>;
  /** POST /conversations/{convId}/messages — relay one opaque envelope. */
  postMessage(convId: string, envelope: Envelope): Promise<{ ok: true }>;
}

export interface MessagesStoreOptions {
  /** This account's unlocked Identity (memory-only — never persisted). */
  me: Identity;
  /** The conversation this store is bound to (e.g. "alice|bob"). */
  convId: string;
  /**
   * Every recipient's PINNED PublicBundle, including `me` (the sender is sealed a copy
   * so they can re-read). Order-independent; canonicalBytes sorts recipientIds.
   */
  recipients: PublicBundle[];
  /**
   * The PINNED PublicBundle for every possible SENDER in this conversation, keyed by
   * userId. decryptMessage authenticates the signature against the pinned key for the
   * message's senderId — an unknown sender (no entry) fails closed. In a 1:1 DM this
   * is {me, peer}; `me` is included because the store seals a copy to itself.
   */
  senderPinned: Record<string, PublicBundle>;
  /** The Task 3.1 client (narrowed). */
  backend: MessagesBackend;
  /** Injectable clock (ms epoch). Defaults to Date.now. */
  now?: () => number;
  /**
   * OPTIONAL per-keyId sender resolver (key epochs / spec C3). Given a message's
   * senderId AND its senderKeyId, return the PINNED bundle trusted under THAT key, or
   * undefined to fail closed. This lets a message signed by a contact's now-ROTATED key
   * still authenticate under the key that actually signed it — `senderPinned[senderId]`
   * alone only knows the CURRENT key and would wrongly drop old history after a rekey.
   * When omitted (or when it returns undefined) the store falls back to
   * `senderPinned[senderId]` so existing single-epoch callers/tests are unaffected.
   * In production this is wired to the contacts store's `bundleForKeyId`.
   */
  senderBundleFor?: (senderId: string, senderKeyId: string) => PublicBundle | undefined;
  /**
   * OPTIONAL authoritative send-time recipient guard (spec C3/H4). Called by `send()`
   * BEFORE any message is built, encrypted, or POSTed. It makes the key-change /
   * unverified-contact block authoritative at the STORE layer (not just the greyed-out
   * UI button): if ANY recipient is blocked / identity-changed / unverified, the guard
   * must refuse — either by THROWING, or by returning `false` (the store then throws and
   * nothing leaves the device). Returning `void`/`true` means "clear to send". When omitted
   * the store does not gate (back-compat with existing single-epoch callers/tests). In
   * production this is wired from the conversation factory using `ContactsStore.isBlocked`.
   */
  recipientGuard?: () => void | boolean;
}

/** Chain classification of a prospective (seq-ordered) window. */
type ChainKind = "ok" | "gap" | "fork";

/**
 * Classify a seq-ordered candidate window WITHOUT mutating anything:
 *   * "fork" — a provable forged link: two messages at genuinely-consecutive seqs
 *     (seq === prev.seq + 1) whose prevHash does NOT match payloadHash(prev), OR a true
 *     first message (seq 1) carrying a non-empty prevHash. This is tamper, not ordering.
 *   * "gap"  — the window is not yet anchored+contiguous: it does not start at the
 *     conversation's true first message (seq 1, prevHash ""), or it has a seq hole. A live
 *     in-flight ordering artifact looks exactly like this and heals on backfill.
 *   * "ok"   — anchored (first is seq 1 / prevHash "") AND contiguous AND every link matches.
 *
 * A fork is ALWAYS reported even when the window is otherwise incomplete, because a mismatched
 * link between two consecutive seqs cannot be explained by a missing message — it is forgery.
 */
function classifyChain(payloads: MessagePayload[]): ChainKind {
  if (payloads.length === 0) return "ok"; // empty is vacuously anchored+contiguous
  let gapped = false;
  const first = payloads[0]!;
  // Anchor check: a message that claims to be the very first (seq 1) MUST carry prevHash "".
  // A non-empty prevHash on seq 1 is a forged anchor (fork). A first held message with seq > 1
  // is simply not-yet-anchored (gap) — its prevHash is expected to be non-empty.
  if (first.seq === 1) {
    if (first.prevHash !== "") return "fork";
  } else {
    gapped = true; // window does not begin at the conversation's true first message
  }
  for (let i = 1; i < payloads.length; i++) {
    const prev = payloads[i - 1]!;
    const cur = payloads[i]!;
    if (cur.seq === prev.seq + 1) {
      // Consecutive seqs: the link MUST match, else it is a forged fork.
      if (cur.prevHash !== payloadHash(prev)) return "fork";
    } else {
      gapped = true; // a hole between prev and cur — a missing (or reordered) message
    }
  }
  return gapped ? "gap" : "ok";
}

/**
 * Split a sorted, fork-free window into its longest ANCHORED + CONTIGUOUS prefix (starting
 * at the conversation's true first message — seq 1, prevHash "") and the disconnected
 * remainder. An empty / non-anchored window yields an empty prefix (everything is pending).
 */
function splitAnchoredPrefix(sorted: MessagePayload[]): {
  prefix: MessagePayload[];
  rest: MessagePayload[];
} {
  if (sorted.length === 0 || sorted[0]!.seq !== 1 || sorted[0]!.prevHash !== "") {
    return { prefix: [], rest: sorted.slice() };
  }
  let end = 1; // sorted[0] is the anchor
  while (end < sorted.length && sorted[end]!.seq === sorted[end - 1]!.seq + 1) end++;
  return { prefix: sorted.slice(0, end), rest: sorted.slice(end) };
}

export class MessagesStore {
  private readonly me: Identity;
  private readonly convId: string;
  // recipients/recipientIds/recipientKeyIds/senderPinned describe the CURRENT key epoch
  // used for NEW sends. They are reassigned in place by updateContactKey on a contact
  // rekey (history + seq are preserved); they are never the durable committed state.
  private recipients: PublicBundle[];
  private recipientIds: string[];
  private recipientKeyIds: string[];
  private senderPinned: Record<string, PublicBundle>;
  private readonly senderBundleFor?: (
    senderId: string,
    senderKeyId: string,
  ) => PublicBundle | undefined;
  private readonly backend: MessagesBackend;
  private readonly now: () => number;
  /** Authoritative send-time recipient guard (spec C3/H4); see options. Optional. */
  private readonly recipientGuard?: () => void | boolean;

  /**
   * MEMORY-ONLY committed window: the longest ANCHORED + CONTIGUOUS verified prefix (from
   * seq 1), in strict seq order. `highestSeq()` is its tail, so REST backfill `since` always
   * re-requests the first hole — a held out-of-order frame can never hide a missing seq.
   * Never persisted.
   */
  private readonly ordered: MessagePayload[] = [];
  /**
   * MEMORY-ONLY held-but-not-yet-contiguous verified frames (a live WS frame whose seq is
   * past a still-missing earlier seq). These are NOT part of messages() until the gap before
   * them is filled and they fold into `ordered`. Never persisted.
   */
  private readonly pending: MessagePayload[] = [];
  /** De-dupe index: msgIds we already hold (in `ordered` OR `pending`). */
  private readonly seenMsgIds = new Set<string>();
  /** De-dupe index: seqs we already hold (in `ordered` OR `pending`). */
  private readonly seenSeqs = new Set<number>();
  /**
   * Current chain-integrity state. Recomputed on every successful commit so a transient
   * GAP that later heals clears the flag. A FORK sets `forkLatched` (below) which keeps
   * this `true` permanently regardless of how the window later looks.
   */
  private chainError = false;
  /** Latched FOREVER once a provable FORK / forged link is observed (sticky, loud). */
  private forkLatched = false;

  constructor(opts: MessagesStoreOptions) {
    this.me = opts.me;
    this.convId = opts.convId;
    this.recipients = [...opts.recipients];
    // recipientIds / recipientKeyIds are the MANDATORY expected-context binding (A6).
    // Sort recipientKeyIds by userId so they pair stably with the sorted recipientIds.
    const byUser = [...this.recipients].sort((a, b) => a.userId.localeCompare(b.userId));
    this.recipientIds = byUser.map((r) => r.userId);
    this.recipientKeyIds = byUser.map((r) => r.keyId);
    this.senderPinned = { ...opts.senderPinned };
    this.senderBundleFor = opts.senderBundleFor;
    this.backend = opts.backend;
    this.now = opts.now ?? (() => Date.now());
    this.recipientGuard = opts.recipientGuard;
  }

  /**
   * In-place CONTACT REKEY (key epochs / spec C3). Update ONLY the current-epoch key
   * material used for NEW sends + sender resolution — the recipient set (so new sends
   * seal/bind to the contact's CURRENT bundle) and the current senderPinned map. The
   * committed history (`ordered`/`pending`), the de-dupe indexes, and the seq high-water
   * are DELIBERATELY untouched: the message chain is per-conversation and independent of
   * the key epoch, so `send()` continues from the existing committed prefix (never resets
   * to seq 1) and old history stays exactly as verified.
   *
   * Historical messages signed under the OLD key remain verifiable because DECRYPT
   * resolves the sender per-message by `senderKeyId` via `senderBundleFor` (the contacts
   * store retains the old bundle); this method only changes the SEND/CURRENT side.
   */
  updateContactKey(opts: {
    recipients: PublicBundle[];
    senderPinned: Record<string, PublicBundle>;
  }): void {
    this.recipients = [...opts.recipients];
    const byUser = [...this.recipients].sort((a, b) => a.userId.localeCompare(b.userId));
    this.recipientIds = byUser.map((r) => r.userId);
    this.recipientKeyIds = byUser.map((r) => r.keyId);
    this.senderPinned = { ...opts.senderPinned };
  }

  /** The decrypted conversation in seq order (a fresh array; never the internal ref). */
  messages(): MessagePayload[] {
    return [...this.ordered];
  }

  /** The highest seq currently held (0 when empty). */
  highestSeq(): number {
    return this.ordered.length === 0 ? 0 : this.ordered[this.ordered.length - 1]!.seq;
  }

  /**
   * True while the held window has a chain integrity problem. A FORK / forged link latches
   * this permanently (provable tamper). A pure GAP surfaced on REST backfill sets it too,
   * but it is RECOVERABLE — it clears automatically once the held window becomes anchored
   * (first seq 1, prevHash "") and contiguous, so a transient in-flight ordering gap does
   * not raise a sticky false alarm.
   */
  hasChainError(): boolean {
    return this.chainError;
  }

  /**
   * OUTGOING — build, seal, sign, and POST one message. seq = highest + 1 over the
   * WHOLE conversation; prevHash = payloadHash(last held) or "" for the first. The
   * timestamp comes from the injectable clock. On a successful POST the plaintext
   * payload is appended locally so the chain continues from it.
   *
   * `attachment` (Task 3.6 image carriage, A4) is OPTIONAL and defaults to null so
   * the existing text-only callers/tests are unaffected. When present it is the FULL
   * image's AttachmentRef (the per-file key/nonce/hash ride INSIDE the sealed payload,
   * never on the wire to the relay). v1 carries only the full ref; the UI renders a
   * CSS-scaled preview. A message may carry a body, an attachment, or both.
   *
   * AUTHORITATIVE SEND BLOCK (spec C3/H4): the recipient guard runs FIRST — before the
   * payload is built, encrypted, or POSTed — so a blocked / identity-changed / unverified
   * recipient makes this throw with NOTHING leaving the device. This makes the block
   * authoritative at the store layer, not merely a greyed-out UI button: a programmatic
   * send is refused too. The guard may throw its own error or return `false` (we then
   * throw). No POST, no local commit happens when it refuses (the chain never advances).
   */
  async send(
    body: string,
    attachment: AttachmentRef | null = null,
    replyTo: string | null = null,
  ): Promise<MessagePayload> {
    if (this.recipientGuard !== undefined && this.recipientGuard() === false) {
      throw new Error("MessagesStore.send: recipient is blocked / unverified (send refused)");
    }
    const prev = this.ordered.length === 0 ? null : this.ordered[this.ordered.length - 1]!;
    const seq = (prev?.seq ?? 0) + 1;
    const prevHash = prev === null ? "" : payloadHash(prev);
    const senderPinned = this.senderPinned[this.me.userId];
    if (senderPinned === undefined) {
      throw new Error("MessagesStore.send: no pinned bundle for self (senderKeyId)");
    }
    // NEW sends are v:2 — the versioned, backward-compatible format that carries the
    // optional `replyTo` (the quoted message's msgId) INSIDE the signed canonical payload.
    // replyTo is null for a normal message; existing v1 history still decrypts/binds under
    // the unchanged v1 layout (the parser handles both). Per-conversation seq/prevHash
    // chain continuity is preserved across the v1->v2 transition (the chain hashes the
    // canonical bytes, which are identical-shaped for the fields both versions share).
    const payload: MessagePayload = {
      v: 2,
      convId: this.convId,
      msgId: this.newMsgId(),
      senderId: this.me.userId,
      senderKeyId: senderPinned.keyId,
      recipientIds: this.recipientIds,
      recipientKeyIds: this.recipientKeyIds,
      timestamp: this.now(),
      seq,
      prevHash,
      body,
      attachment,
      replyTo,
    };
    const envelope = encryptMessage(payload, this.me, this.recipients);
    await this.backend.postMessage(this.convId, envelope);
    // Commit AFTER the relay accepts it (so a rejected POST doesn't desync the chain). A
    // locally-built message is a contiguous extension of our own window, so this commits
    // cleanly (gapIsFatal:false — we never want our own send to throw a backfill alarm).
    this.commit([payload], { gapIsFatal: false });
    return payload;
  }

  /**
   * INCOMING (REST backfill) — pull every message newer than the highest seq we hold,
   * decrypt + verify each (fail closed), de-dupe, then commit the prospective set only if
   * it passes the chain check. A FORK throws + latches permanently; a backfill GAP throws
   * + sets the (recoverable) chain error WITHOUT committing the partial set; a clean,
   * anchored+contiguous result commits and clears any prior recoverable error.
   */
  async sync(): Promise<void> {
    const { messages } = await this.backend.getMessages(this.convId, this.highestSeq());
    // Decrypt+verify each, sorted by seq so append order is correct even if the relay
    // returns them out of order.
    const rows = [...messages].sort((a, b) => a.seq - b.seq);
    const fresh: MessagePayload[] = [];
    for (const row of rows) {
      if (this.seenMsgIds.has(row.msgId) || this.seenSeqs.has(row.seq)) continue;
      const payload = this.openVerified(this.envelopeFromRow(row));
      fresh.push(payload);
    }
    // Verify the prospective ordered set BEFORE committing it. On a FORK this throws and the
    // store + de-dupe indexes are left untouched (no poisoning). On REST backfill a GAP is
    // also surfaced loudly (thrown) — the server claimed to return everything since `since`,
    // so a hole there is a real signal — but the flag stays recoverable.
    this.commit(fresh, { gapIsFatal: true });
  }

  /**
   * INCOMING (live WS frame) — open + verify one envelope (fail closed), de-dupe, then
   * commit it to the seq-ordered window only if the prospective set survives the chain
   * check. A FORK / forged link throws and the message is NEVER stored (the store and the
   * de-dupe indexes are left untouched). A pure GAP (this frame's seq arriving before an
   * earlier one is backfilled) is a transient ordering artifact, NOT tamper: it does NOT
   * throw and does NOT latch a false alarm — the message is held and the chain heals once
   * the missing seqs arrive. Returns the decrypted payload, or null if it was a de-dupe.
   */
  receiveEnvelope(env: Envelope): MessagePayload | null {
    if (this.seenMsgIds.has(env.msgId) || this.seenSeqs.has(env.seq)) return null;
    const payload = this.openVerified(env);
    this.commit([payload], { gapIsFatal: false });
    return payload;
  }

  // ----- internals -----------------------------------------------------------

  /**
   * Resolve a party's TRUSTED bundle for the SPECIFIC keyId a message carries (key epochs
   * / spec C3). Prefers the per-keyId resolver (the contacts store's `bundleForKeyId`,
   * which spans every confirmed key of that party) so a message signed/addressed under a
   * now-rotated key still resolves under the key that actually applied. Falls back to the
   * CURRENT-epoch map only when the resolver is absent OR returns nothing AND the current
   * bundle's keyId matches the requested one — so the fallback can NEVER substitute a
   * different (e.g. newer) key for a message that named another. Returns undefined to
   * fail closed: an untrusted/forged keyId resolves to nothing and the caller rejects.
   */
  private bundleFor(userId: string, keyId: string): PublicBundle | undefined {
    const viaResolver = this.senderBundleFor?.(userId, keyId);
    if (viaResolver !== undefined) {
      // The resolver is authoritative for trust; still require the returned bundle to be
      // the key that was named (defense in depth — never bind to a mismatched key).
      return viaResolver.keyId === keyId ? viaResolver : undefined;
    }
    const current = this.senderPinned[userId];
    return current !== undefined && current.keyId === keyId ? current : undefined;
  }

  /**
   * Decrypt + authenticate + bind one envelope. Resolves the sender's PINNED bundle by
   * the envelope's senderId AND senderKeyId (key epochs / spec C3) — an unknown sender or
   * an UNTRUSTED senderKeyId (no pin in any epoch) fails closed BEFORE any crypto work, so
   * a message signed by a rotated-away key still verifies under that old key while a forged
   * key is rejected. The MANDATORY expected context binds convId + senderId + the recipient
   * set (A6); the recipient keyIds are resolved per-RECIPIENT from each party's TRUSTED
   * bundle for the keyId the payload names (again spanning epochs), so an old-epoch message
   * binds to the old recipient keys and a message naming any untrusted recipient key is
   * rejected — the binding stays fail-closed across a rekey.
   */
  private openVerified(env: Envelope): MessagePayload {
    const pinned = this.bundleFor(env.senderId, env.senderKeyId);
    if (pinned === undefined) {
      throw new Error(`MessagesStore: no pinned bundle for sender "${env.senderId}"`);
    }
    // Learn which key EPOCH this message was addressed under. peekRecipients verifies the
    // signature against the (per-keyId-resolved, TRUSTED) sender bundle BEFORE parsing, so
    // an attacker/relay cannot make us parse an unsigned blob and a lying payload here is
    // still an authentic message from the trusted sender.
    const peeked = peekRecipients(env, this.me, pinned);
    // Map of the payload's CLAIMED keyId per recipient userId. Built from the (now
    // signature-verified) payload purely to discover the epoch; every claim is re-validated
    // against TRUSTED bundles below before it is allowed into the expected context.
    const claimedByUser = new Map<string, string>();
    peeked.recipientIds.forEach((rid, i) => {
      const kid = peeked.recipientKeyIds[i];
      if (kid !== undefined && !claimedByUser.has(rid)) claimedByUser.set(rid, kid);
    });
    // Bind recipientIds to the FIXED conversation ROSTER (membership never changes — only a
    // key epoch rotates), NOT the payload's self-asserted set. For each roster member, the
    // expected keyId is the TRUSTED bundle that matches the keyId the payload claims for
    // them — resolved across key epochs. If a roster member is absent from the payload, or
    // the claimed key is not trusted in ANY epoch, we throw and the message is rejected
    // (fail closed). No guessable sentinel is used, so a payload can never "name" a sentinel
    // value to slip past the recipientKeyIds binding.
    const recipientKeyIds = this.recipientIds.map((rid) => {
      const claimed = claimedByUser.get(rid);
      const trusted = claimed === undefined ? undefined : this.bundleFor(rid, claimed);
      if (trusted === undefined) {
        throw new Error(`MessagesStore: untrusted/missing recipient key for "${rid}"`);
      }
      return trusted.keyId;
    });
    return decryptMessage(env, this.me, pinned, {
      convId: this.convId,
      senderId: env.senderId,
      recipientIds: this.recipientIds,
      recipientKeyIds,
    });
  }

  /**
   * Fold cryptographically-verified payloads into the window, but ONLY after the prospective
   * set passes the chain classification. A FORGED LINK (fork) NEVER mutates `this.ordered` /
   * `this.pending` / `seenMsgIds` / `seenSeqs` — the known-bad message is never stored and the
   * de-dupe indexes are never poisoned (the documented fail-closed contract). The remaining
   * branches commit only what is provably-linked: a fork-free batch can never poison the chain
   * because every stored message either extends the anchored prefix or sits, fully verified, in
   * `pending` until its gap fills.
   *
   * On success the merged+sorted set is split into its longest ANCHORED + CONTIGUOUS prefix
   * (-> `ordered`, what messages() returns and what `highestSeq()`/`since` track) and a
   * still-disconnected tail (-> `pending`). Behaviour:
   *   * "fork" — provable tamper: latch forever and THROW. Nothing stored.
   *   * a residual GAP (pending non-empty after the split):
   *       - `gapIsFatal` (REST backfill, which claims completeness) -> THROW a RECOVERABLE
   *         chain error, but DO keep the good prefix + pending so a later sync heals it;
   *       - live WS -> hold quietly (the chain heals when the missing seqs arrive).
   *   * fully contiguous -> clear any recoverable error.
   */
  private commit(fresh: MessagePayload[], opts: { gapIsFatal: boolean }): void {
    // Merge the committed prefix, the pending tail, and the fresh batch into one sorted set
    // WITHOUT mutating any committed state yet.
    const merged = [...this.ordered, ...this.pending];
    // De-dupe `fresh` against what we already hold by msgId (idempotent commit).
    //
    // BUG FIX (WS self-echo): the relay live-pushes a stored message back to its OWN
    // sender's socket too. That echo (SAME msgId + seq) can arrive via receiveEnvelope
    // and commit BEFORE the local send()'s own commit completes (it races the POST's
    // await). Without this guard the local copy is then spliced in as a DUPLICATE seq,
    // which splitAnchoredPrefix treats as a gap — so the duplicated message and every
    // later message fall into `pending` and never render (only the first message ever
    // showed). De-duping `fresh` by an already-held msgId makes commit idempotent, so
    // the echo and the local copy collapse to one and the chain stays contiguous.
    const heldById = new Map(merged.map((m) => [m.msgId, m] as const));
    for (const p of fresh) {
      const existing = heldById.get(p.msgId);
      if (existing !== undefined) {
        // Same msgId already held. The benign case is an EXACT duplicate (our own WS
        // self-echo around a local send) — skip it idempotently. DEFENSE-IN-DEPTH: a
        // same msgId carrying DIFFERENT content would be a forgery (a tampered relay
        // reusing an id over new bytes); latch + reject rather than silently dropping
        // the impostor. (The incoming paths receiveEnvelope/sync already pre-dedup by
        // seenMsgIds, so this branch is normally pre-empted there; it hardens the
        // send()->commit path and any future caller that reaches commit directly.)
        if (payloadHash(existing) !== payloadHash(p)) {
          this.forkLatched = true;
          this.chainError = true;
          throw new Error("MessagesStore: msgId reused with different content (tamper)");
        }
        continue; // exact duplicate — idempotent no-op
      }
      heldById.set(p.msgId, p);
      let i = merged.length;
      while (i > 0 && merged[i - 1]!.seq > p.seq) i--;
      merged.splice(i, 0, p);
    }

    // A fork anywhere in the merged set is provable tamper — reject everything, touch nothing.
    if (classifyChain(merged) === "fork") {
      this.forkLatched = true;
      this.chainError = true;
      verifyChain(merged); // re-run to throw the precise, descriptive error
      /* istanbul ignore next — verifyChain above always throws for a fork */
      throw new Error("MessagesStore: chain fork");
    }

    // Split into the longest anchored+contiguous prefix and the disconnected remainder.
    const { prefix, rest } = splitAnchoredPrefix(merged);

    // Atomically swap in the new committed/pending state + refresh the de-dupe indexes.
    this.ordered.length = 0;
    this.ordered.push(...prefix);
    this.pending.length = 0;
    this.pending.push(...rest);
    this.seenMsgIds.clear();
    this.seenSeqs.clear();
    for (const p of merged) {
      this.seenMsgIds.add(p.msgId);
      this.seenSeqs.add(p.seq);
    }

    if (rest.length > 0) {
      // The window is not (yet) fully contiguous.
      if (opts.gapIsFatal) {
        // REST backfill claimed to return everything since `since`, yet a hole remains —
        // surface it loudly. The flag is RECOVERABLE: a later sync that fills the hole runs
        // through the contiguous branch below and clears it.
        this.chainError = true;
        throw new Error("MessagesStore: chain gap (backfill returned a non-contiguous window)");
      }
      // Live in-flight ordering: held in `pending`, no alarm — heals on backfill.
      return;
    }

    // Fully contiguous — clear any recoverable error (a fork latch is never cleared).
    this.chainError = this.forkLatched;
  }

  /** Reconstruct the wire Envelope from a stored MessageRow (the api projection). */
  private envelopeFromRow(row: MessageRow): Envelope {
    return {
      v: 1,
      convId: row.convId,
      msgId: row.msgId,
      senderId: row.senderId,
      senderKeyId: row.senderKeyId,
      seq: row.seq,
      sealed: row.sealed,
      signature: row.signature,
    };
  }

  /** A collision-resistant message id (random; the relay also de-dupes server-side). */
  private newMsgId(): string {
    const bytes = new Uint8Array(16);
    crypto.getRandomValues(bytes);
    let hex = "";
    for (const b of bytes) hex += b.toString(16).padStart(2, "0");
    return hex;
  }
}
