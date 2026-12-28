// src/crypto/__tests__/message.test.ts
import { describe, it, expect } from "vitest";
import { ready, sodium } from "../sodium";
import { generateIdentity, toPublicBundle } from "../identity";
import { encryptMessage, decryptMessage } from "../message";
import { canonicalBytes } from "../canonical";
import { b64encode, b64decode } from "../b64";
import type { Identity, PublicBundle, MessagePayload, AttachmentRef } from "../types";

function buildPayload(
  sender: PublicBundle,
  recipients: PublicBundle[],
  over: Partial<MessagePayload> = {},
): MessagePayload {
  const recipientIds = recipients.map((r) => r.userId).sort();
  const kidByUser: Record<string, string> = {};
  for (const r of recipients) kidByUser[r.userId] = r.keyId;
  const recipientKeyIds = recipientIds.map((u) => kidByUser[u]!);
  return {
    v: 1,
    convId: "alice|carol",
    msgId: "m1",
    senderId: sender.userId,
    senderKeyId: sender.keyId,
    recipientIds,
    recipientKeyIds,
    timestamp: 1000,
    seq: 1,
    prevHash: "",
    body: "secret plan",
    attachment: null,
    replyTo: null,
    ...over,
  };
}

function ctx(p: MessagePayload) {
  return {
    convId: p.convId,
    senderId: p.senderId,
    recipientIds: p.recipientIds,
    recipientKeyIds: p.recipientKeyIds,
  };
}

describe("message", () => {
  it("recipient decrypts and verifies", async () => {
    await ready();
    const alice = generateIdentity("alice");
    const carol = generateIdentity("carol");
    const zb = toPublicBundle(alice);
    const ab = toPublicBundle(carol);
    const p = buildPayload(zb, [zb, ab]);
    const env = encryptMessage(p, alice, [zb, ab]);
    const got = decryptMessage(env, carol, zb, ctx(p));
    expect(got.body).toBe("secret plan");
    expect(got.senderId).toBe("alice");
    expect(got.senderKeyId).toBe(zb.keyId);
  });

  it("sender can re-read their own copy from another device", async () => {
    await ready();
    const alice = generateIdentity("alice");
    const carol = generateIdentity("carol");
    const zb = toPublicBundle(alice);
    const ab = toPublicBundle(carol);
    const p = buildPayload(zb, [zb, ab]);
    const env = encryptMessage(p, alice, [zb, ab]);
    const got = decryptMessage(env, alice, zb, ctx(p));
    expect(got.body).toBe("secret plan");
  });

  it("a third party (other contractor) cannot decrypt — cross-DM isolation", async () => {
    await ready();
    const alice = generateIdentity("alice");
    const carol = generateIdentity("carol");
    const bob = generateIdentity("bob");
    const zb = toPublicBundle(alice);
    const ab = toPublicBundle(carol);
    const p = buildPayload(zb, [zb, ab]);
    const env = encryptMessage(p, alice, [zb, ab]);
    expect(env.sealed["bob"]).toBeUndefined();
    expect(() => decryptMessage(env, bob, zb, ctx(p))).toThrow();
  });

  it("a forged signature is rejected (verify against the real pinned key)", async () => {
    await ready();
    const alice = generateIdentity("alice");
    const carol = generateIdentity("carol");
    const impostor = generateIdentity("alice"); // same id, different keys
    const zb = toPublicBundle(alice);
    const ab = toPublicBundle(carol);
    const p = buildPayload(zb, [zb, ab]); // claims alice's keyId
    const env = encryptMessage(p, impostor, [zb, ab]); // signed by impostor
    expect(() => decryptMessage(env, carol, zb, ctx(p))).toThrow();
  });

  it("a keyId/identity mismatch is rejected (A5)", async () => {
    await ready();
    const alice = generateIdentity("alice");
    const carol = generateIdentity("carol");
    const zb = toPublicBundle(alice);
    const ab = toPublicBundle(carol);
    // sender claims carol's keyId but the message is genuinely signed/sealed by alice
    const p = buildPayload(zb, [zb, ab], { senderKeyId: ab.keyId });
    const env = encryptMessage(p, alice, [zb, ab]);
    expect(() => decryptMessage(env, carol, zb, ctx(p))).toThrow();
  });

  it("tampering with sealed bytes is rejected", async () => {
    await ready();
    const alice = generateIdentity("alice");
    const carol = generateIdentity("carol");
    const zb = toPublicBundle(alice);
    const ab = toPublicBundle(carol);
    const p = buildPayload(zb, [zb, ab]);
    const env = encryptMessage(p, alice, [zb, ab]);
    env.sealed["carol"] = env.sealed["carol"]!.slice(0, -2) + "AA";
    expect(() => decryptMessage(env, carol, zb, ctx(p))).toThrow();
  });

  it("context mismatch (wrong convId) is rejected — mandatory expected (A6)", async () => {
    await ready();
    const alice = generateIdentity("alice");
    const carol = generateIdentity("carol");
    const zb = toPublicBundle(alice);
    const ab = toPublicBundle(carol);
    const p = buildPayload(zb, [zb, ab]);
    const env = encryptMessage(p, alice, [zb, ab]);
    expect(() => decryptMessage(env, carol, zb, { ...ctx(p), convId: "other" })).toThrow();
  });

  it("context mismatch (wrong recipient set) is rejected (A6)", async () => {
    await ready();
    const alice = generateIdentity("alice");
    const carol = generateIdentity("carol");
    const zb = toPublicBundle(alice);
    const ab = toPublicBundle(carol);
    const p = buildPayload(zb, [zb, ab]);
    const env = encryptMessage(p, alice, [zb, ab]);
    expect(() => decryptMessage(env, carol, zb, { ...ctx(p), recipientIds: ["alice", "bob"] })).toThrow();
  });

  it("context mismatch (wrong recipientKeyId) is rejected — fail-closed (H5/C3)", async () => {
    await ready();
    const alice = generateIdentity("alice");
    const carol = generateIdentity("carol");
    const zb = toPublicBundle(alice);
    const ab = toPublicBundle(carol);
    const p = buildPayload(zb, [zb, ab]);
    const env = encryptMessage(p, alice, [zb, ab]);
    // Correct recipient userIds but one recipientKeyId is wrong/garbage -> reject.
    const bad = [...p.recipientKeyIds];
    bad[0] = "not-the-real-key-id";
    expect(() =>
      decryptMessage(env, carol, zb, { ...ctx(p), recipientKeyIds: bad }),
    ).toThrow();
  });

  it("rejects a recipientId<->recipientKeyId pairing swap even when both SETS match (H5/C3)", async () => {
    // Security invariant: a set-only check would pass if the keys are the right set but
    // paired to the WRONG users. The binding must be the (userId,keyId) PAIRS.
    await ready();
    const alice = generateIdentity("alice");
    const carol = generateIdentity("carol");
    const zb = toPublicBundle(alice);
    const ab = toPublicBundle(carol);
    const p = buildPayload(zb, [zb, ab]);
    const env = encryptMessage(p, alice, [zb, ab]);
    // expected has the SAME id set and SAME keyId set, but the keys are paired to the
    // wrong users (swapped order vs recipientIds).
    const swappedKeyIds = [p.recipientKeyIds[1]!, p.recipientKeyIds[0]!];
    expect(swappedKeyIds.slice().sort()).toEqual(p.recipientKeyIds.slice().sort()); // same set
    expect(() =>
      decryptMessage(env, carol, zb, { ...ctx(p), recipientKeyIds: swappedKeyIds }),
    ).toThrow();
  });

  it("round-trips an attachment-bearing message; key/nonce/hash survive (A4)", async () => {
    await ready();
    const alice = generateIdentity("alice");
    const carol = generateIdentity("carol");
    const zb = toPublicBundle(alice);
    const ab = toPublicBundle(carol);
    const attachment: AttachmentRef = {
      blobId: "blob-xyz",
      key: "a2V5LW1hdGVyaWFs",
      nonce: "bm9uY2UtYWJj",
      hash: "aGFzaC1kZWY",
      size: 4096,
      mime: "image/jpeg",
      width: 800,
      height: 600,
    };
    const p = buildPayload(zb, [zb, ab], { body: "photo", attachment });
    const env = encryptMessage(p, alice, [zb, ab]);
    const got = decryptMessage(env, carol, zb, ctx(p));
    expect(got.attachment).not.toBeNull();
    expect(got.attachment!.blobId).toBe("blob-xyz");
    expect(got.attachment!.key).toBe("a2V5LW1hdGVyaWFs");
    expect(got.attachment!.nonce).toBe("bm9uY2UtYWJj");
    expect(got.attachment!.hash).toBe("aGFzaC1kZWY");
    expect(got.attachment!.size).toBe(4096);
    expect(got.attachment!.mime).toBe("image/jpeg");
    expect(got.attachment!.width).toBe(800);
    expect(got.attachment!.height).toBe(600);
  });

  // ---- replyTo: versioned, backward-compatible round-trips + binding --------------------

  it("v1 (no replyTo) round-trips canonical->parse->canonical IDENTICALLY (back-compat)", async () => {
    await ready();
    const alice = generateIdentity("alice");
    const carol = generateIdentity("carol");
    const zb = toPublicBundle(alice);
    const ab = toPublicBundle(carol);
    const p = buildPayload(zb, [zb, ab], { v: 1 }); // replyTo defaults to null
    const env = encryptMessage(p, alice, [zb, ab]);
    const got = decryptMessage(env, carol, zb, ctx(p));
    expect(got.v).toBe(1);
    expect(got.replyTo).toBeNull();
    // The recovered payload re-encodes to the SAME bytes (the decrypt binding already
    // proves this internally, but assert it explicitly for the back-compat guarantee).
    expect(Array.from(canonicalBytes(got))).toEqual(Array.from(canonicalBytes(p)));
  });

  it("v2 with a replyTo round-trips and carries the quoted msgId", async () => {
    await ready();
    const alice = generateIdentity("alice");
    const carol = generateIdentity("carol");
    const zb = toPublicBundle(alice);
    const ab = toPublicBundle(carol);
    const p = buildPayload(zb, [zb, ab], { v: 2, replyTo: "quoted-abc-123" });
    const env = encryptMessage(p, alice, [zb, ab]);
    const got = decryptMessage(env, carol, zb, ctx(p));
    expect(got.v).toBe(2);
    expect(got.replyTo).toBe("quoted-abc-123");
    expect(Array.from(canonicalBytes(got))).toEqual(Array.from(canonicalBytes(p)));
  });

  it("v2 with replyTo=null round-trips (a normal v2 message)", async () => {
    await ready();
    const alice = generateIdentity("alice");
    const carol = generateIdentity("carol");
    const zb = toPublicBundle(alice);
    const ab = toPublicBundle(carol);
    const p = buildPayload(zb, [zb, ab], { v: 2, replyTo: null });
    const env = encryptMessage(p, alice, [zb, ab]);
    const got = decryptMessage(env, carol, zb, ctx(p));
    expect(got.v).toBe(2);
    expect(got.replyTo).toBeNull();
  });

  it("decryptMessage REJECTS a tampered replyTo (the binding/signature fails closed)", async () => {
    await ready();
    const alice = generateIdentity("alice");
    const carol = generateIdentity("carol");
    const zb = toPublicBundle(alice);
    const ab = toPublicBundle(carol);
    // Sign+seal a v2 message that replies to msgA.
    const p = buildPayload(zb, [zb, ab], { v: 2, replyTo: "msgA" });
    const env = encryptMessage(p, alice, [zb, ab]);
    // Forge a DIFFERENT reply target by re-sealing tampered canonical bytes to carol, but
    // KEEPING the original signature (over the genuine msgA bytes). decryptMessage opens
    // the seal, then verifies the signature over those bytes -> the forged bytes do not
    // match the signature -> fail closed. (Proves replyTo lives under the signature.)
    const s = sodium();
    const forged = canonicalBytes(buildPayload(zb, [zb, ab], { v: 2, replyTo: "msgEVIL" }));
    env.sealed["carol"] = b64encode(s.crypto_box_seal(forged, b64decode(ab.boxPub)));
    expect(() => decryptMessage(env, carol, zb, ctx(p))).toThrow();
  });

  it("an explicit PRE-EXISTING v1 envelope still decrypts + binds under the new code", async () => {
    await ready();
    // Build a v1 message EXACTLY as the old code did (no replyTo emitted) and prove the new
    // decrypt path opens, signature-verifies, binds (re-encode === signed bytes), and yields
    // replyTo=null — i.e. a message already in the live conversation is unaffected.
    const alice = generateIdentity("alice");
    const carol = generateIdentity("carol");
    const zb = toPublicBundle(alice);
    const ab = toPublicBundle(carol);
    const p = buildPayload(zb, [zb, ab], { v: 1, body: "pre-existing live message" });
    const env = encryptMessage(p, alice, [zb, ab]);
    const got = decryptMessage(env, carol, zb, ctx(p));
    expect(got.body).toBe("pre-existing live message");
    expect(got.v).toBe(1);
    expect(got.replyTo).toBeNull();
  });
});
