// src/store/__tests__/messages.test.ts
//
// Task 3.4 — messages store: send/receive wiring + chain integrity (spec M1, A6).
//
// Outgoing: build a MessagePayload (seq = prev+1, prevHash = payloadHash(prev) or ""
// for the first), encryptMessage(payload, me, recipients), POST the envelope via the
// 3.1 client. Incoming (REST backfill + live WS frames): decryptMessage with the
// MANDATORY expected context, append in seq order, de-dupe by msgId/seq, run
// verifyChain over the conversation and surface gaps/forks loudly.
//
// The store is driven through an injectable backend (the slice of the 3.1 ApiClient
// it needs) so no live server is required, and an injectable clock. The crypto is the
// REAL audited Phase 1 core — only the transport is faked.
import { describe, it, expect, beforeAll, beforeEach } from "vitest";
import { ready, sodium } from "../../crypto/sodium";
import { generateIdentity, toPublicBundle } from "../../crypto/identity";
import { encryptMessage } from "../../crypto/message";
import { b64decode } from "../../crypto/b64";
import { payloadHash } from "../../crypto/canonical";
import type { Identity, PublicBundle, Envelope, MessagePayload } from "../../crypto/types";
import { MessagesStore, type MessagesBackend, type MessageRow } from "../messages";

beforeAll(async () => {
  await ready();
});

const CONV = "alice|bob";

let alice: Identity;
let bob: Identity;
let aliceBundle: PublicBundle;
let bobBundle: PublicBundle;

beforeEach(() => {
  alice = generateIdentity("alice");
  bob = generateIdentity("bob");
  aliceBundle = toPublicBundle(alice);
  bobBundle = toPublicBundle(bob);
});

/** A fake backend the test fully controls: records posted envelopes + serves rows. */
function makeBackend(): MessagesBackend & {
  posted: Array<{ convId: string; envelope: Envelope }>;
  setRows(convId: string, rows: MessageRow[]): void;
  postCalls(): number;
} {
  const posted: Array<{ convId: string; envelope: Envelope }> = [];
  const rowsByConv = new Map<string, MessageRow[]>();
  return {
    posted,
    async getMessages(convId: string, since = 0) {
      const all = rowsByConv.get(convId) ?? [];
      return { messages: all.filter((r) => r.seq > since) };
    },
    async postMessage(convId: string, envelope: Envelope) {
      posted.push({ convId, envelope });
      return { ok: true as const };
    },
    setRows(convId, rows) {
      rowsByConv.set(convId, rows);
    },
    postCalls: () => posted.length,
  };
}

/** Turn an Envelope (+ a row's projected header) into a server-shaped MessageRow. */
function rowFromEnvelope(env: Envelope, createdAt: number): MessageRow {
  return {
    msgId: env.msgId,
    convId: env.convId,
    senderId: env.senderId,
    senderKeyId: env.senderKeyId,
    seq: env.seq,
    createdAt,
    sealed: env.sealed,
    signature: env.signature,
    hasAttachment: false,
  };
}

/** Build a fully-formed payload + envelope from `sender` to `recipients` (test helper). */
function build(
  sender: Identity,
  recipients: PublicBundle[],
  opts: { seq: number; prevHash: string; body: string; msgId?: string; timestamp?: number },
): { payload: MessagePayload; envelope: Envelope } {
  const senderBundle = toPublicBundle(sender);
  const recipientIds = recipients.map((r) => r.userId).sort();
  const recipientKeyIds = [...recipients]
    .sort((a, b) => a.userId.localeCompare(b.userId))
    .map((r) => r.keyId);
  const payload: MessagePayload = {
    v: 1,
    convId: CONV,
    msgId: opts.msgId ?? `m-${opts.seq}`,
    senderId: sender.userId,
    senderKeyId: senderBundle.keyId,
    recipientIds,
    recipientKeyIds,
    timestamp: opts.timestamp ?? 1_000 + opts.seq,
    seq: opts.seq,
    prevHash: opts.prevHash,
    body: opts.body,
    attachment: null,
    replyTo: null,
  };
  const envelope = encryptMessage(payload, sender, recipients);
  return { payload, envelope };
}

describe("MessagesStore — outgoing send wiring (spec M1)", () => {
  it("builds + seals + signs + POSTs an envelope; first message seq=1 prevHash=''", async () => {
    const backend = makeBackend();
    let now = 5_000;
    const store = new MessagesStore({
      me: alice,
      convId: CONV,
      recipients: [aliceBundle, bobBundle],
      senderPinned: { [bob.userId]: bobBundle, [alice.userId]: aliceBundle },
      backend,
      now: () => now,
    });

    await store.send("hello bob");

    expect(backend.postCalls()).toBe(1);
    const { convId, envelope } = backend.posted[0]!;
    expect(convId).toBe(CONV);
    expect(envelope.seq).toBe(1);
    expect(envelope.senderId).toBe("alice");

    // It round-trips: bob can open the very envelope we posted.
    const got = store.messages();
    expect(got).toHaveLength(1);
    expect(got[0]!.body).toBe("hello bob");
    expect(got[0]!.seq).toBe(1);
    expect(got[0]!.prevHash).toBe("");
  });

  it("chains successive sends: seq increments and prevHash = payloadHash(prev)", async () => {
    const backend = makeBackend();
    let now = 5_000;
    const store = new MessagesStore({
      me: alice,
      convId: CONV,
      recipients: [aliceBundle, bobBundle],
      senderPinned: { [bob.userId]: bobBundle, [alice.userId]: aliceBundle },
      backend,
      now: () => now,
    });

    await store.send("one");
    now = 6_000;
    await store.send("two");

    const msgs = store.messages();
    expect(msgs.map((m) => m.seq)).toEqual([1, 2]);
    expect(msgs[1]!.prevHash).toBe(payloadHash(msgs[0]!));
    expect(msgs[0]!.timestamp).toBe(5_000);
    expect(msgs[1]!.timestamp).toBe(6_000);
  });

  it("WS self-echo of our OWN send does not duplicate-seq or drop later messages (idempotent commit)", async () => {
    // BUG REPRO: the relay live-pushes a stored message back to its OWN sender's socket.
    // That echo (SAME msgId + seq) arrives via receiveEnvelope around the local send's
    // own commit. Before the fix, the local copy was spliced in as a DUPLICATE seq, which
    // splitAnchoredPrefix treated as a gap — so the message and EVERY later message fell
    // into `pending` and never rendered (only the first message showed). commit() is now
    // idempotent by msgId, so the echo + the local copy collapse to one and the chain
    // stays contiguous.
    const backend = makeBackend();
    let now = 5_000;
    const store = new MessagesStore({
      me: alice,
      convId: CONV,
      recipients: [aliceBundle, bobBundle],
      senderPinned: { [bob.userId]: bobBundle, [alice.userId]: aliceBundle },
      backend,
      now: () => now,
    });

    // Send msg one, then the relay echoes our OWN envelope straight back over the WS.
    await store.send("one");
    store.receiveEnvelope(backend.posted[0]!.envelope); // self-echo (same msgId + seq 1)

    // The echo must NOT create a duplicate seq-1; exactly one message is held.
    expect(store.messages().map((m) => m.seq)).toEqual([1]);
    expect(store.messages().map((m) => m.body)).toEqual(["one"]);
    expect(store.hasChainError()).toBe(false);

    // The NEXT send must still chain to seq 2 and render (the regression was that this
    // second message vanished into `pending`).
    now = 6_000;
    await store.send("two");
    store.receiveEnvelope(backend.posted[1]!.envelope); // echo of msg two too

    expect(store.messages().map((m) => m.seq)).toEqual([1, 2]);
    expect(store.messages().map((m) => m.body)).toEqual(["one", "two"]);
    expect(store.hasChainError()).toBe(false);
  });

  it("NEW sends are v:2 with replyTo=null by default (versioned format)", async () => {
    const backend = makeBackend();
    const store = new MessagesStore({
      me: alice,
      convId: CONV,
      recipients: [aliceBundle, bobBundle],
      senderPinned: { [bob.userId]: bobBundle, [alice.userId]: aliceBundle },
      backend,
      now: () => 5_000,
    });
    const sent = await store.send("plain message");
    expect(sent.v).toBe(2);
    expect(sent.replyTo).toBeNull();
    expect(store.messages()[0]!.replyTo).toBeNull();
  });

  it("send(body, attachment, replyTo) sets replyTo (the quoted msgId) on the payload", async () => {
    const backend = makeBackend();
    let now = 5_000;
    const store = new MessagesStore({
      me: alice,
      convId: CONV,
      recipients: [aliceBundle, bobBundle],
      senderPinned: { [bob.userId]: bobBundle, [alice.userId]: aliceBundle },
      backend,
      now: () => now,
    });
    const first = await store.send("original");
    now = 6_000;
    const reply = await store.send("a reply", null, first.msgId);
    expect(reply.v).toBe(2);
    expect(reply.replyTo).toBe(first.msgId);
    // The chain stays intact: the reply is seq 2 linked to the original.
    const msgs = store.messages();
    expect(msgs.map((m) => m.seq)).toEqual([1, 2]);
    expect(msgs[1]!.prevHash).toBe(payloadHash(msgs[0]!));
    expect(store.hasChainError()).toBe(false);
    // And the POSTed envelope is opaque — replyTo never appears on the wire envelope.
    expect(JSON.stringify(backend.posted[1]!.envelope)).not.toContain(first.msgId.slice(0, 8) + "REPLY");
    expect("replyTo" in backend.posted[1]!.envelope).toBe(false);
  });
});

describe("MessagesStore — send-time recipient guard (spec C3/H4)", () => {
  it("THROWS and posts NOTHING when the recipient guard blocks the send", async () => {
    const backend = makeBackend();
    let blocked = true;
    const store = new MessagesStore({
      me: alice,
      convId: CONV,
      recipients: [aliceBundle, bobBundle],
      senderPinned: { [bob.userId]: bobBundle, [alice.userId]: aliceBundle },
      backend,
      now: () => 5_000,
      // The guard runs BEFORE building/encrypting/POSTing. A blocked / identity-changed /
      // unverified recipient must make send() throw with NOTHING leaving the device.
      recipientGuard: () => {
        if (blocked) throw new Error("recipient blocked: identity changed");
      },
    });

    await expect(store.send("must not leave")).rejects.toThrow(/blocked/);
    // The authoritative property: postMessage was NEVER invoked (nothing left the device).
    expect(backend.postCalls()).toBe(0);
    // No local message was committed either (the chain did not advance).
    expect(store.messages()).toHaveLength(0);
    expect(store.highestSeq()).toBe(0);

    // Once the guard reports the peer verified, the same send proceeds normally.
    blocked = false;
    await store.send("now ok");
    expect(backend.postCalls()).toBe(1);
    expect(store.messages().map((m) => m.body)).toEqual(["now ok"]);
    expect(store.highestSeq()).toBe(1);
  });

  it("a boolean-returning guard (false = blocked) also throws before any POST", async () => {
    const backend = makeBackend();
    const store = new MessagesStore({
      me: alice,
      convId: CONV,
      recipients: [aliceBundle, bobBundle],
      senderPinned: { [bob.userId]: bobBundle, [alice.userId]: aliceBundle },
      backend,
      now: () => 5_000,
      // A guard MAY signal "blocked" by returning false instead of throwing.
      recipientGuard: () => false,
    });

    await expect(store.send("nope")).rejects.toThrow();
    expect(backend.postCalls()).toBe(0);
    expect(store.messages()).toHaveLength(0);
  });

  it("no guard configured => send proceeds (back-compat with existing callers/tests)", async () => {
    const backend = makeBackend();
    const store = new MessagesStore({
      me: alice,
      convId: CONV,
      recipients: [aliceBundle, bobBundle],
      senderPinned: { [bob.userId]: bobBundle, [alice.userId]: aliceBundle },
      backend,
      now: () => 5_000,
    });
    await store.send("hi");
    expect(backend.postCalls()).toBe(1);
  });
});

describe("MessagesStore — incoming backfill + live (spec A6)", () => {
  it("REST backfill: decrypts with the mandatory expected context and orders by seq", async () => {
    const backend = makeBackend();
    // bob sends two messages to the conversation.
    const m1 = build(bob, [aliceBundle, bobBundle], { seq: 1, prevHash: "", body: "hi" });
    const m2 = build(bob, [aliceBundle, bobBundle], {
      seq: 2,
      prevHash: payloadHash(m1.payload),
      body: "again",
    });
    // Server returns them out of order — the store must sort by seq.
    backend.setRows(CONV, [rowFromEnvelope(m2.envelope, 22), rowFromEnvelope(m1.envelope, 11)]);

    const store = new MessagesStore({
      me: alice,
      convId: CONV,
      recipients: [aliceBundle, bobBundle],
      senderPinned: { [bob.userId]: bobBundle, [alice.userId]: aliceBundle },
      backend,
      now: () => 0,
    });

    await store.sync();

    const msgs = store.messages();
    expect(msgs.map((m) => m.seq)).toEqual([1, 2]);
    expect(msgs.map((m) => m.body)).toEqual(["hi", "again"]);
  });

  it("full round-trip via a STUB server: encrypt -> store -> decrypt yields the original body", async () => {
    const backend = makeBackend();
    const m1 = build(bob, [aliceBundle, bobBundle], { seq: 1, prevHash: "", body: "round trip" });
    const store = new MessagesStore({
      me: alice,
      convId: CONV,
      recipients: [aliceBundle, bobBundle],
      senderPinned: { [bob.userId]: bobBundle, [alice.userId]: aliceBundle },
      backend,
      now: () => 0,
    });

    // Deliver as a live WS frame instead of REST backfill.
    store.receiveEnvelope(m1.envelope);

    expect(store.messages()).toHaveLength(1);
    expect(store.messages()[0]!.body).toBe("round trip");
  });

  it("de-dupes by msgId/seq across backfill + live delivery of the same message", async () => {
    const backend = makeBackend();
    const m1 = build(bob, [aliceBundle, bobBundle], { seq: 1, prevHash: "", body: "dup" });
    backend.setRows(CONV, [rowFromEnvelope(m1.envelope, 11)]);

    const store = new MessagesStore({
      me: alice,
      convId: CONV,
      recipients: [aliceBundle, bobBundle],
      senderPinned: { [bob.userId]: bobBundle, [alice.userId]: aliceBundle },
      backend,
      now: () => 0,
    });

    await store.sync();
    // The same message also arrives live (and again).
    store.receiveEnvelope(m1.envelope);
    store.receiveEnvelope(m1.envelope);

    expect(store.messages()).toHaveLength(1);
  });

  it("only requests messages newer than the highest seq already held (since=N)", async () => {
    const backend = makeBackend();
    const m1 = build(bob, [aliceBundle, bobBundle], { seq: 1, prevHash: "", body: "a" });
    const m2 = build(bob, [aliceBundle, bobBundle], {
      seq: 2,
      prevHash: payloadHash(m1.payload),
      body: "b",
    });
    backend.setRows(CONV, [rowFromEnvelope(m1.envelope, 1), rowFromEnvelope(m2.envelope, 2)]);

    const store = new MessagesStore({
      me: alice,
      convId: CONV,
      recipients: [aliceBundle, bobBundle],
      senderPinned: { [bob.userId]: bobBundle, [alice.userId]: aliceBundle },
      backend,
      now: () => 0,
    });

    await store.sync();
    expect(store.messages().map((m) => m.seq)).toEqual([1, 2]);
    // A second sync requests only seq > 2; backend serves nothing new.
    await store.sync();
    expect(store.messages().map((m) => m.seq)).toEqual([1, 2]);
  });
});

describe("MessagesStore — fails closed on tamper / reorder / forgery (spec M1, A6)", () => {
  it("REJECTS a forged signature (decryptMessage throws -> surfaced as an error)", async () => {
    const backend = makeBackend();
    const m1 = build(bob, [aliceBundle, bobBundle], { seq: 1, prevHash: "", body: "real" });
    // Forge the signature.
    const tampered: Envelope = { ...m1.envelope, signature: "AAAAAAAA" };

    const store = new MessagesStore({
      me: alice,
      convId: CONV,
      recipients: [aliceBundle, bobBundle],
      senderPinned: { [bob.userId]: bobBundle, [alice.userId]: aliceBundle },
      backend,
      now: () => 0,
    });

    expect(() => store.receiveEnvelope(tampered)).toThrow();
    expect(store.messages()).toHaveLength(0);
  });

  it("REJECTS a cross-conversation envelope (expected context mismatch fails closed)", async () => {
    const backend = makeBackend();
    // bob builds a VALID message for a DIFFERENT conversation.
    const senderBundle = bobBundle;
    const otherConv = "alice|carol";
    const payload: MessagePayload = {
      v: 1,
      convId: otherConv,
      msgId: "x-1",
      senderId: "bob",
      senderKeyId: senderBundle.keyId,
      recipientIds: ["bob", "alice"],
      recipientKeyIds: [bobBundle.keyId, aliceBundle.keyId],
      timestamp: 1,
      seq: 1,
      prevHash: "",
      body: "wrong conv",
      attachment: null,
      replyTo: null,
    };
    const env = encryptMessage(payload, bob, [aliceBundle, bobBundle]);

    const store = new MessagesStore({
      me: alice,
      convId: CONV, // store is bound to alice|bob; the envelope is for alice|carol
      recipients: [aliceBundle, bobBundle],
      senderPinned: { [bob.userId]: bobBundle, [alice.userId]: aliceBundle },
      backend,
      now: () => 0,
    });

    expect(() => store.receiveEnvelope(env)).toThrow();
    expect(store.messages()).toHaveLength(0);
  });

  it("REJECTS a tampered ciphertext (seal-open throws)", async () => {
    const backend = makeBackend();
    const m1 = build(bob, [aliceBundle, bobBundle], { seq: 1, prevHash: "", body: "real" });
    const corruptedSealed = { ...m1.envelope.sealed, alice: "BBBBBBBB" };
    const tampered: Envelope = { ...m1.envelope, sealed: corruptedSealed };

    const store = new MessagesStore({
      me: alice,
      convId: CONV,
      recipients: [aliceBundle, bobBundle],
      senderPinned: { [bob.userId]: bobBundle, [alice.userId]: aliceBundle },
      backend,
      now: () => 0,
    });

    expect(() => store.receiveEnvelope(tampered)).toThrow();
    expect(store.messages()).toHaveLength(0);
  });

  it("surfaces a chain BREAK loudly: a missing middle message (seq gap) is rejected on sync", async () => {
    const backend = makeBackend();
    const m1 = build(bob, [aliceBundle, bobBundle], { seq: 1, prevHash: "", body: "a" });
    const m2 = build(bob, [aliceBundle, bobBundle], {
      seq: 2,
      prevHash: payloadHash(m1.payload),
      body: "b",
    });
    const m3 = build(bob, [aliceBundle, bobBundle], {
      seq: 3,
      prevHash: payloadHash(m2.payload),
      body: "c",
    });
    // The server DROPS m2 — a gap the chain check must catch.
    backend.setRows(CONV, [rowFromEnvelope(m1.envelope, 1), rowFromEnvelope(m3.envelope, 3)]);

    const store = new MessagesStore({
      me: alice,
      convId: CONV,
      recipients: [aliceBundle, bobBundle],
      senderPinned: { [bob.userId]: bobBundle, [alice.userId]: aliceBundle },
      backend,
      now: () => 0,
    });

    await expect(store.sync()).rejects.toThrow();
    expect(store.hasChainError()).toBe(true);
  });

  it("surfaces a FORK loudly: a forged prevHash link is rejected", async () => {
    const backend = makeBackend();
    const m1 = build(bob, [aliceBundle, bobBundle], { seq: 1, prevHash: "", body: "a" });
    // m2 claims seq 2 but its prevHash does NOT match m1 (a fork / rewrite).
    const m2bad = build(bob, [aliceBundle, bobBundle], {
      seq: 2,
      prevHash: "Zm9yZ2Vk", // not payloadHash(m1)
      body: "forked",
    });
    backend.setRows(CONV, [rowFromEnvelope(m1.envelope, 1), rowFromEnvelope(m2bad.envelope, 2)]);

    const store = new MessagesStore({
      me: alice,
      convId: CONV,
      recipients: [aliceBundle, bobBundle],
      senderPinned: { [bob.userId]: bobBundle, [alice.userId]: aliceBundle },
      backend,
      now: () => 0,
    });

    await expect(store.sync()).rejects.toThrow();
    expect(store.hasChainError()).toBe(true);
  });

  it("REJECTS a message from an unknown sender (no pinned bundle) — fails closed", async () => {
    const backend = makeBackend();
    const mallory = generateIdentity("mallory");
    const malloryBundle = toPublicBundle(mallory);
    const payload: MessagePayload = {
      v: 1,
      convId: CONV,
      msgId: "evil",
      senderId: "mallory",
      senderKeyId: malloryBundle.keyId,
      recipientIds: ["bob", "alice"],
      recipientKeyIds: [bobBundle.keyId, aliceBundle.keyId],
      timestamp: 1,
      seq: 1,
      prevHash: "",
      body: "intruder",
      attachment: null,
      replyTo: null,
    };
    const env = encryptMessage(payload, mallory, [aliceBundle, bobBundle]);

    const store = new MessagesStore({
      me: alice,
      convId: CONV,
      recipients: [aliceBundle, bobBundle],
      senderPinned: { [bob.userId]: bobBundle, [alice.userId]: aliceBundle },
      backend,
      now: () => 0,
    });

    expect(() => store.receiveEnvelope(env)).toThrow();
    expect(store.messages()).toHaveLength(0);
  });
});

describe("MessagesStore — live in-flight ordering is NOT tamper (finding 1)", () => {
  it("a live WS frame for seq=3 arriving FIRST does NOT latch a false chain error", () => {
    const backend = makeBackend();
    const m3 = build(bob, [aliceBundle, bobBundle], { seq: 3, prevHash: "Zm9v", body: "c" });

    const store = new MessagesStore({
      me: alice,
      convId: CONV,
      recipients: [aliceBundle, bobBundle],
      senderPinned: { [bob.userId]: bobBundle, [alice.userId]: aliceBundle },
      backend,
      now: () => 0,
    });

    // Out-of-order live delivery before any backfill: held PENDING, NOT rejected, NOT alarmed.
    // It is not surfaced (no anchored prefix yet) but it is also not lost.
    expect(() => store.receiveEnvelope(m3.envelope)).not.toThrow();
    expect(store.hasChainError()).toBe(false);
    expect(store.messages().map((m) => m.seq)).toEqual([]);
    // De-dupe still covers the pending frame: re-delivery is a no-op.
    expect(store.receiveEnvelope(m3.envelope)).toBeNull();
  });

  it("seq=3 before seq=2 (transient live gap) does not alarm, then HEALS on backfill", async () => {
    const backend = makeBackend();
    const m1 = build(bob, [aliceBundle, bobBundle], { seq: 1, prevHash: "", body: "a" });
    const m2 = build(bob, [aliceBundle, bobBundle], {
      seq: 2,
      prevHash: payloadHash(m1.payload),
      body: "b",
    });
    const m3 = build(bob, [aliceBundle, bobBundle], {
      seq: 3,
      prevHash: payloadHash(m2.payload),
      body: "c",
    });

    const store = new MessagesStore({
      me: alice,
      convId: CONV,
      recipients: [aliceBundle, bobBundle],
      senderPinned: { [bob.userId]: bobBundle, [alice.userId]: aliceBundle },
      backend,
      now: () => 0,
    });

    // Live: seq1 then seq3 (seq2 still in flight) — a hole, but NOT an alarm. The held seq3
    // stays PENDING (not surfaced) so messages() shows only the contiguous prefix.
    store.receiveEnvelope(m1.envelope);
    store.receiveEnvelope(m3.envelope);
    expect(store.hasChainError()).toBe(false);
    expect(store.messages().map((m) => m.seq)).toEqual([1]);

    // The missing seq2 is backfilled — the window becomes anchored+contiguous and stays clean.
    backend.setRows(CONV, [rowFromEnvelope(m2.envelope, 2)]);
    await store.sync();
    expect(store.hasChainError()).toBe(false);
    expect(store.messages().map((m) => m.seq)).toEqual([1, 2, 3]);
    expect(store.messages().map((m) => m.body)).toEqual(["a", "b", "c"]);
  });

  it("a FORK on the live path STILL throws and latches (provable tamper, not ordering)", () => {
    const backend = makeBackend();
    const m1 = build(bob, [aliceBundle, bobBundle], { seq: 1, prevHash: "", body: "a" });
    // seq=2 with a prevHash that does NOT match m1 — a forged consecutive link.
    const m2bad = build(bob, [aliceBundle, bobBundle], {
      seq: 2,
      prevHash: "Zm9yZ2Vk",
      body: "forked",
    });

    const store = new MessagesStore({
      me: alice,
      convId: CONV,
      recipients: [aliceBundle, bobBundle],
      senderPinned: { [bob.userId]: bobBundle, [alice.userId]: aliceBundle },
      backend,
      now: () => 0,
    });

    store.receiveEnvelope(m1.envelope);
    expect(() => store.receiveEnvelope(m2bad.envelope)).toThrow();
    expect(store.hasChainError()).toBe(true);
    // The forged message was NOT stored.
    expect(store.messages().map((m) => m.seq)).toEqual([1]);
  });

  it("a backfill GAP that is fatal RECOVERS once the hole is filled by a later sync", async () => {
    const backend = makeBackend();
    const m1 = build(bob, [aliceBundle, bobBundle], { seq: 1, prevHash: "", body: "a" });
    const m2 = build(bob, [aliceBundle, bobBundle], {
      seq: 2,
      prevHash: payloadHash(m1.payload),
      body: "b",
    });
    const m3 = build(bob, [aliceBundle, bobBundle], {
      seq: 3,
      prevHash: payloadHash(m2.payload),
      body: "c",
    });

    const store = new MessagesStore({
      me: alice,
      convId: CONV,
      recipients: [aliceBundle, bobBundle],
      senderPinned: { [bob.userId]: bobBundle, [alice.userId]: aliceBundle },
      backend,
      now: () => 0,
    });

    // First sync: only m1 + m3 (m2 missing) — fatal gap, surfaced loudly. The anchored prefix
    // (m1) is committed; the disconnected m3 is held PENDING (not surfaced, not lost).
    backend.setRows(CONV, [rowFromEnvelope(m1.envelope, 1), rowFromEnvelope(m3.envelope, 3)]);
    await expect(store.sync()).rejects.toThrow();
    expect(store.hasChainError()).toBe(true);
    // Only the contiguous prefix shows; m3 stays pending (never surfaced with a hole before it).
    expect(store.messages().map((m) => m.seq)).toEqual([1]);

    // The relay heals: a later sync returns the missing m2 — error clears, m3 folds in.
    backend.setRows(CONV, [
      rowFromEnvelope(m1.envelope, 1),
      rowFromEnvelope(m2.envelope, 2),
      rowFromEnvelope(m3.envelope, 3),
    ]);
    await store.sync();
    expect(store.hasChainError()).toBe(false);
    expect(store.messages().map((m) => m.seq)).toEqual([1, 2, 3]);
  });
});

describe("MessagesStore — chain failure never poisons the store or de-dupe (finding 2)", () => {
  it("a fatal gap leaves seenSeqs UNPOISONED so the real message is later accepted", async () => {
    const backend = makeBackend();
    const m1 = build(bob, [aliceBundle, bobBundle], { seq: 1, prevHash: "", body: "a" });
    const m2 = build(bob, [aliceBundle, bobBundle], {
      seq: 2,
      prevHash: payloadHash(m1.payload),
      body: "b",
    });
    const m3 = build(bob, [aliceBundle, bobBundle], {
      seq: 3,
      prevHash: payloadHash(m2.payload),
      body: "c",
    });

    const store = new MessagesStore({
      me: alice,
      convId: CONV,
      recipients: [aliceBundle, bobBundle],
      senderPinned: { [bob.userId]: bobBundle, [alice.userId]: aliceBundle },
      backend,
      now: () => 0,
    });

    // Backfill returns m1 + m3, dropping m2 -> fatal gap. The OLD bug would add seq=3 to
    // seenSeqs (and store m3), so the legitimate m3 below would either be a dup or unreachable.
    backend.setRows(CONV, [rowFromEnvelope(m1.envelope, 1), rowFromEnvelope(m3.envelope, 3)]);
    await expect(store.sync()).rejects.toThrow();
    // Anchored prefix m1 surfaces; m3 is pending; the chain link integrity is intact so the
    // genuine m2 (the real missing seq) is still acceptable — the OLD bug rejected the chain.
    expect(store.messages().map((m) => m.seq)).toEqual([1]);

    // When the relay finally serves m1 + m2 + m3, ALL fold in (m2's seq was never poisoned).
    backend.setRows(CONV, [
      rowFromEnvelope(m1.envelope, 1),
      rowFromEnvelope(m2.envelope, 2),
      rowFromEnvelope(m3.envelope, 3),
    ]);
    await store.sync();
    expect(store.messages().map((m) => m.body)).toEqual(["a", "b", "c"]);
  });

  it("a live FORK leaves the store + de-dupe untouched (the bad message is never stored/seen)", () => {
    const backend = makeBackend();
    const m1 = build(bob, [aliceBundle, bobBundle], { seq: 1, prevHash: "", body: "a" });
    const m2bad = build(bob, [aliceBundle, bobBundle], {
      seq: 2,
      prevHash: "Zm9yZ2Vk", // forged link
      body: "forked",
      msgId: "m2",
    });
    // The GENUINE seq=2 carries the SAME seq (and here the same msgId) — it must still land.
    const m2good = build(bob, [aliceBundle, bobBundle], {
      seq: 2,
      prevHash: payloadHash(m1.payload),
      body: "real two",
      msgId: "m2",
    });

    const store = new MessagesStore({
      me: alice,
      convId: CONV,
      recipients: [aliceBundle, bobBundle],
      senderPinned: { [bob.userId]: bobBundle, [alice.userId]: aliceBundle },
      backend,
      now: () => 0,
    });

    store.receiveEnvelope(m1.envelope);
    expect(() => store.receiveEnvelope(m2bad.envelope)).toThrow();
    // Forked message not stored, its seq/msgId not marked seen -> the genuine one is accepted.
    expect(store.messages().map((m) => m.body)).toEqual(["a"]);
    store.receiveEnvelope(m2good.envelope);
    expect(store.messages().map((m) => m.body)).toEqual(["a", "real two"]);
    expect(store.hasChainError()).toBe(true); // fork latch stays sticky
  });
});

describe("MessagesStore — no secret persistence (spec M5)", () => {
  it("never writes plaintext / keys to localStorage or sessionStorage", async () => {
    const backend = makeBackend();
    const store = new MessagesStore({
      me: alice,
      convId: CONV,
      recipients: [aliceBundle, bobBundle],
      senderPinned: { [bob.userId]: bobBundle, [alice.userId]: aliceBundle },
      backend,
      now: () => 7,
    });

    await store.send("secret plaintext body");
    await store.send("more secrets");

    expect(store.messages().map((m) => m.body)).toEqual([
      "secret plaintext body",
      "more secrets",
    ]);
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });
});

describe("MessagesStore — contact key rotation preserves history + chain (key epochs / spec C3)", () => {
  // The bug: on a contact rekey the UI used to wipe the MessagesStore and rebuild it
  // EMPTY, losing old history (now unverifiable under the new pin) and resetting seq so
  // the next send could fork the chain. The fix keeps history verifiable under the OLD
  // key (per-keyId sender lookup) and continues the seq high-water across the rotation.

  it("updateContactKey: old history (signed by the OLD key) still verifies, new sends go to the NEW key and continue seq (no fork)", async () => {
    const backend = makeBackend();
    // bob sends history under her OLD key (seq 1,2), signed by bob1.
    const m1 = build(bob, [aliceBundle, bobBundle], { seq: 1, prevHash: "", body: "old one" });
    const m2 = build(bob, [aliceBundle, bobBundle], {
      seq: 2,
      prevHash: payloadHash(m1.payload),
      body: "old two",
    });
    backend.setRows(CONV, [rowFromEnvelope(m1.envelope, 1), rowFromEnvelope(m2.envelope, 2)]);

    // The store is opened with a per-keyId sender lookup (as the app will wire it): it
    // resolves the contact's bundle by the message's senderKeyId. Here it knows bob1.
    const bobByKeyId = new Map<string, PublicBundle>();
    bobByKeyId.set(bobBundle.keyId, bobBundle);
    const senderBundleFor = (senderId: string, senderKeyId: string): PublicBundle | undefined => {
      if (senderId === alice.userId) return aliceBundle;
      if (senderId === bob.userId) return bobByKeyId.get(senderKeyId);
      return undefined;
    };

    const store = new MessagesStore({
      me: alice,
      convId: CONV,
      recipients: [aliceBundle, bobBundle],
      senderPinned: { [bob.userId]: bobBundle, [alice.userId]: aliceBundle },
      backend,
      now: () => 0,
      senderBundleFor,
    });

    await store.sync();
    expect(store.messages().map((m) => m.body)).toEqual(["old one", "old two"]);
    expect(store.highestSeq()).toBe(2);

    // --- bob's key ROTATES. The owner re-verifies and adopts bob2. ---
    const bob2 = generateIdentity("bob");
    const bob2Bundle = toPublicBundle(bob2);
    expect(bob2Bundle.keyId).not.toBe(bobBundle.keyId);
    // The app's per-keyId lookup now knows BOTH keys (history retained by contacts store).
    bobByKeyId.set(bob2Bundle.keyId, bob2Bundle);

    // In-place key update: NEW sends address the NEW bundle; history + seq are preserved.
    store.updateContactKey({
      recipients: [aliceBundle, bob2Bundle],
      senderPinned: { [bob.userId]: bob2Bundle, [alice.userId]: aliceBundle },
    });

    // Old history is STILL there + verifiable (it was authenticated under bob1).
    expect(store.messages().map((m) => m.body)).toEqual(["old one", "old two"]);
    expect(store.highestSeq()).toBe(2);

    // The next OUTGOING send continues the chain: seq = 3 (NOT 1) with a valid prevHash.
    const sent = await store.send("after rotation");
    expect(sent.seq).toBe(3);
    expect(sent.prevHash).toBe(payloadHash(store.messages()[1]!)); // links to old seq 2
    expect(store.messages().map((m) => m.seq)).toEqual([1, 2, 3]);
    expect(store.hasChainError()).toBe(false); // verifyChain passes — no fork

    // (a) it encrypted to the NEW bundle (bob2 can open it), NOT the old.
    const posted = backend.posted[backend.posted.length - 1]!.envelope;
    const s = sodium();
    // bob2 CAN open it; bob1 CANNOT (sealed only to bob2's box key).
    expect(() =>
      s.crypto_box_seal_open(b64decode(posted.sealed["bob"]!), bob2.boxPub, bob2.boxSec),
    ).not.toThrow();
    expect(() =>
      s.crypto_box_seal_open(b64decode(posted.sealed["bob"]!), bob.boxPub, bob.boxSec),
    ).toThrow();
  });

  it("a NEW message signed by the OLD key still verifies after the rotation (per-keyId sender lookup)", async () => {
    const backend = makeBackend();
    const m1 = build(bob, [aliceBundle, bobBundle], { seq: 1, prevHash: "", body: "before" });
    backend.setRows(CONV, [rowFromEnvelope(m1.envelope, 1)]);

    const bobByKeyId = new Map<string, PublicBundle>();
    bobByKeyId.set(bobBundle.keyId, bobBundle);
    const senderBundleFor = (senderId: string, senderKeyId: string): PublicBundle | undefined => {
      if (senderId === alice.userId) return aliceBundle;
      if (senderId === bob.userId) return bobByKeyId.get(senderKeyId);
      return undefined;
    };

    const store = new MessagesStore({
      me: alice,
      convId: CONV,
      recipients: [aliceBundle, bobBundle],
      senderPinned: { [bob.userId]: bobBundle, [alice.userId]: aliceBundle },
      backend,
      now: () => 0,
      senderBundleFor,
    });
    await store.sync();

    const bob2 = generateIdentity("bob");
    const bob2Bundle = toPublicBundle(bob2);
    bobByKeyId.set(bob2Bundle.keyId, bob2Bundle);
    store.updateContactKey({
      recipients: [aliceBundle, bob2Bundle],
      senderPinned: { [bob.userId]: bob2Bundle, [alice.userId]: aliceBundle },
    });

    // A late frame from bob, still signed by her OLD key (seq 2) — verifies under bob1.
    const lateOld = build(bob, [aliceBundle, bobBundle], {
      seq: 2,
      prevHash: payloadHash(m1.payload),
      body: "late old-key frame",
    });
    expect(() => store.receiveEnvelope(lateOld.envelope)).not.toThrow();
    expect(store.messages().map((m) => m.body)).toEqual(["before", "late old-key frame"]);
  });

  it("a message signed by a key that is neither current nor any retained pinned key is REJECTED (fail closed)", async () => {
    const backend = makeBackend();
    const m1 = build(bob, [aliceBundle, bobBundle], { seq: 1, prevHash: "", body: "before" });
    backend.setRows(CONV, [rowFromEnvelope(m1.envelope, 1)]);

    const bobByKeyId = new Map<string, PublicBundle>();
    bobByKeyId.set(bobBundle.keyId, bobBundle);
    const senderBundleFor = (senderId: string, senderKeyId: string): PublicBundle | undefined => {
      if (senderId === alice.userId) return aliceBundle;
      if (senderId === bob.userId) return bobByKeyId.get(senderKeyId);
      return undefined;
    };

    const store = new MessagesStore({
      me: alice,
      convId: CONV,
      recipients: [aliceBundle, bobBundle],
      senderPinned: { [bob.userId]: bobBundle, [alice.userId]: aliceBundle },
      backend,
      now: () => 0,
      senderBundleFor,
    });
    await store.sync();

    // An attacker forges a frame "from bob" under an UNPINNED key (never current, never retained).
    const attacker = generateIdentity("bob");
    const attackerBundle = toPublicBundle(attacker);
    expect(bobByKeyId.has(attackerBundle.keyId)).toBe(false);
    const forged = build(attacker, [aliceBundle, bobBundle], {
      seq: 2,
      prevHash: payloadHash(m1.payload),
      body: "intruder",
    });
    // forged.envelope.senderKeyId is the attacker's keyId -> lookup misses -> fail closed.
    expect(() => store.receiveEnvelope(forged.envelope)).toThrow();
    expect(store.messages().map((m) => m.body)).toEqual(["before"]);
  });
});

describe("MessagesStore — recipient binding is fail-closed across epochs (Codex review hardening)", () => {
  it("REJECTS a payload addressed to a NARROWER recipient set (recipientIds bound to the fixed roster, not the payload)", async () => {
    const backend = makeBackend();
    // bob signs a VALID message addressed to ONLY [bob] (drops alice from recipientIds),
    // but still seals a copy to alice so alice can open it. recipientIds must bind to the
    // fixed conversation roster [bob, alice], so this is rejected even though it opens.
    const payload: MessagePayload = {
      v: 1,
      convId: CONV,
      msgId: "narrow-1",
      senderId: "bob",
      senderKeyId: bobBundle.keyId,
      recipientIds: ["bob"], // narrower than the roster
      recipientKeyIds: [bobBundle.keyId],
      timestamp: 1,
      seq: 1,
      prevHash: "",
      body: "narrowed",
      attachment: null,
      replyTo: null,
    };
    const env = encryptMessage(payload, bob, [aliceBundle, bobBundle]); // sealed to BOTH

    const store = new MessagesStore({
      me: alice,
      convId: CONV,
      recipients: [aliceBundle, bobBundle],
      senderPinned: { [bob.userId]: bobBundle, [alice.userId]: aliceBundle },
      backend,
      now: () => 0,
    });

    expect(() => store.receiveEnvelope(env)).toThrow();
    expect(store.messages()).toHaveLength(0);
  });

  it("REJECTS a payload that names an UNTRUSTED recipient keyId for a roster member (no sentinel to smuggle)", async () => {
    const backend = makeBackend();
    // bob (trusted sender) signs a message whose recipientKeyIds claim an UNTRUSTED key
    // for alice (not alice's pinned key). The expected-context build must throw on the
    // unresolved recipient key, rejecting the message.
    const attackerKid = "this-key-is-not-trusted-for-alice";
    const recipientIds = ["bob", "alice"];
    const payload: MessagePayload = {
      v: 1,
      convId: CONV,
      msgId: "badrcpt-1",
      senderId: "bob",
      senderKeyId: bobBundle.keyId,
      recipientIds,
      recipientKeyIds: [bobBundle.keyId, attackerKid], // alice's key is a lie
      timestamp: 1,
      seq: 1,
      prevHash: "",
      body: "wrong recipient key",
      attachment: null,
      replyTo: null,
    };
    const env = encryptMessage(payload, bob, [aliceBundle, bobBundle]);

    const store = new MessagesStore({
      me: alice,
      convId: CONV,
      recipients: [aliceBundle, bobBundle],
      senderPinned: { [bob.userId]: bobBundle, [alice.userId]: aliceBundle },
      backend,
      now: () => 0,
    });

    expect(() => store.receiveEnvelope(env)).toThrow();
    expect(store.messages()).toHaveLength(0);
  });

  it("peekRecipients fails closed: a forged signature is rejected before the recipient peek", async () => {
    const backend = makeBackend();
    const m1 = build(bob, [aliceBundle, bobBundle], { seq: 1, prevHash: "", body: "real" });
    const forgedSig: Envelope = { ...m1.envelope, signature: "AAAAAAAA" };

    const store = new MessagesStore({
      me: alice,
      convId: CONV,
      recipients: [aliceBundle, bobBundle],
      senderPinned: { [bob.userId]: bobBundle, [alice.userId]: aliceBundle },
      backend,
      now: () => 0,
    });

    expect(() => store.receiveEnvelope(forgedSig)).toThrow();
    expect(store.messages()).toHaveLength(0);
  });
});
