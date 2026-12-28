// src/crypto/__tests__/chain.test.ts
import { describe, it, expect } from "vitest";
import { ready } from "../sodium";
import { payloadHash } from "../canonical";
import { verifyChain } from "../chain";
import type { MessagePayload } from "../types";

function msg(seq: number, prevHash: string, body: string): MessagePayload {
  return {
    v: 1,
    convId: "alice|carol",
    msgId: "m" + seq,
    senderId: "alice",
    senderKeyId: "kid-sender",
    recipientIds: ["carol", "alice"],
    recipientKeyIds: ["kid-carol", "kid-alice"],
    timestamp: 1000 + seq,
    seq,
    prevHash,
    body,
    attachment: null,
    replyTo: null,
  };
}

function wellFormedChain(): MessagePayload[] {
  const p1 = msg(1, "", "first");
  const p2 = msg(2, payloadHash(p1), "second");
  const p3 = msg(3, payloadHash(p2), "third");
  return [p1, p2, p3];
}

describe("verifyChain", () => {
  it("accepts a well-formed chain", async () => {
    await ready();
    expect(() => verifyChain(wellFormedChain())).not.toThrow();
  });

  it("accepts an empty or single-message chain", async () => {
    await ready();
    expect(() => verifyChain([])).not.toThrow();
    expect(() => verifyChain([msg(1, "", "only")])).not.toThrow();
  });

  it("rejects a reordered chain (seq gap/fork)", async () => {
    await ready();
    const [p1, p2, p3] = wellFormedChain();
    expect(() => verifyChain([p1!, p3!, p2!])).toThrow();
  });

  it("rejects a forged prevHash (tamper-evidence)", async () => {
    await ready();
    const chain = wellFormedChain();
    chain[1] = { ...chain[1]!, prevHash: "AAAAAAAAAAAAAAAAAAAAAAAAAAAA" };
    expect(() => verifyChain(chain)).toThrow();
  });

  it("rejects a non-empty prevHash on the first message", async () => {
    await ready();
    const chain = wellFormedChain();
    chain[0] = { ...chain[0]!, prevHash: "AAAAAAAAAAAAAAAAAAAAAAAAAAAA" };
    expect(() => verifyChain(chain)).toThrow();
  });

  it("rejects a seq that does not increment by exactly 1", async () => {
    await ready();
    const p1 = msg(1, "", "a");
    const p3 = msg(3, payloadHash(p1), "c"); // skips seq 2
    expect(() => verifyChain([p1, p3])).toThrow();
  });

  // prevHash continuity must hold across a v1 -> v2 transition in ONE conversation: a
  // conversation that already has v1 messages and then sends a v2 (reply-capable) message
  // links cleanly because the chain hashes the canonical bytes (each version hashes its own
  // layout, and prevHash points at the PREVIOUS message's hash regardless of its version).
  it("holds across a v1-then-v2 sequence (mixed-version conversation)", async () => {
    await ready();
    const p1: MessagePayload = { ...msg(1, "", "v1 first") }; // v:1 from the helper
    const p2: MessagePayload = { ...msg(2, payloadHash(p1), "v2 reply"), v: 2, replyTo: p1.msgId };
    const p3: MessagePayload = { ...msg(3, payloadHash(p2), "v2 normal"), v: 2, replyTo: null };
    expect(() => verifyChain([p1, p2, p3])).not.toThrow();
  });

  it("detects tamper of a v2 message's replyTo via prevHash of the NEXT message", async () => {
    await ready();
    const p1: MessagePayload = { ...msg(1, "", "first") };
    const p2: MessagePayload = { ...msg(2, payloadHash(p1), "reply"), v: 2, replyTo: p1.msgId };
    const p3: MessagePayload = { ...msg(3, payloadHash(p2), "third"), v: 2, replyTo: null };
    // Tamper p2's replyTo AFTER p3's prevHash was computed over the genuine p2 — the chain
    // link p3.prevHash === payloadHash(p2) now fails (replyTo is bound into the hash).
    const tampered = [p1, { ...p2, replyTo: "EVIL" }, p3];
    expect(() => verifyChain(tampered)).toThrow();
  });
});
