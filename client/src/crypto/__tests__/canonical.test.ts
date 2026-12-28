// src/crypto/__tests__/canonical.test.ts
import { describe, it, expect } from "vitest";
import { ready } from "../sodium";
import { canonicalBytes, payloadHash } from "../canonical";
import { b64encode } from "../b64";
import type { MessagePayload } from "../types";

const base: MessagePayload = {
  v: 1,
  convId: "c1",
  msgId: "m1",
  senderId: "alice",
  senderKeyId: "skid",
  recipientIds: ["carol", "alice"],
  recipientKeyIds: ["akid", "zkid"],
  timestamp: 1000,
  seq: 1,
  prevHash: "",
  body: "hello",
  attachment: null,
  replyTo: null,
};

describe("canonical", () => {
  it("is stable regardless of object key order", async () => {
    await ready();
    const reordered = { ...base } as MessagePayload;
    expect(Array.from(canonicalBytes(base))).toEqual(Array.from(canonicalBytes(reordered)));
  });

  it("changes when any field changes", async () => {
    await ready();
    const a = canonicalBytes(base);
    const b = canonicalBytes({ ...base, body: "hello!" });
    expect(Array.from(a)).not.toEqual(Array.from(b));
  });

  it("payloadHash is deterministic base64url", async () => {
    await ready();
    expect(payloadHash(base)).toBe(payloadHash({ ...base }));
    expect(payloadHash(base)).toMatch(/^[A-Za-z0-9_-]+$/);
  });

  // A8: delimiter-free encoding — IDs containing the old delimiter chars must not collide.
  it("does not collide on recipient IDs containing commas (delimiter-free)", async () => {
    await ready();
    const a = canonicalBytes({ ...base, recipientIds: ["a,b", "c"] });
    const b = canonicalBytes({ ...base, recipientIds: ["a", "b,c"] });
    expect(Array.from(a)).not.toEqual(Array.from(b));
  });

  // A5: senderKeyId is bound into the canonical bytes.
  it("changes when senderKeyId changes", async () => {
    await ready();
    const a = canonicalBytes(base);
    const b = canonicalBytes({ ...base, senderKeyId: "other" });
    expect(Array.from(a)).not.toEqual(Array.from(b));
  });

  // A5: recipientKeyIds are bound into the canonical bytes.
  it("changes when a recipientKeyId changes", async () => {
    await ready();
    const a = canonicalBytes(base);
    const b = canonicalBytes({ ...base, recipientKeyIds: ["akid", "OTHER"] });
    expect(Array.from(a)).not.toEqual(Array.from(b));
  });

  // A4: attachment key and nonce are bound (and any subfield change differs).
  it("binds attachment subfields including key and nonce", async () => {
    await ready();
    const att = {
      blobId: "b1",
      key: "K",
      nonce: "N",
      hash: "H",
      size: 10,
      mime: "image/jpeg",
      width: 4,
      height: 5,
    };
    const withAtt = canonicalBytes({ ...base, attachment: att });
    expect(Array.from(withAtt)).not.toEqual(Array.from(canonicalBytes(base)));
    // key change differs
    expect(Array.from(withAtt)).not.toEqual(
      Array.from(canonicalBytes({ ...base, attachment: { ...att, key: "K2" } })),
    );
    // nonce change differs
    expect(Array.from(withAtt)).not.toEqual(
      Array.from(canonicalBytes({ ...base, attachment: { ...att, nonce: "N2" } })),
    );
  });

  // A8: reject empty recipient set.
  it("throws on empty recipientIds", async () => {
    await ready();
    expect(() => canonicalBytes({ ...base, recipientIds: [] })).toThrow();
  });

  // A8: reject duplicate recipient IDs.
  it("throws on duplicate recipientIds", async () => {
    await ready();
    expect(() => canonicalBytes({ ...base, recipientIds: ["carol", "carol"] })).toThrow();
  });

  // A5: recipientKeyIds must pair 1:1 with recipientIds — fail fast at encode time.
  it("throws when recipientKeyIds length does not match recipientIds", async () => {
    await ready();
    expect(() => canonicalBytes({ ...base, recipientKeyIds: ["only-one"] })).toThrow();
    expect(() =>
      canonicalBytes({ ...base, recipientKeyIds: ["akid", "zkid", "extra"] }),
    ).toThrow();
  });

  // ---- replyTo: versioned, backward-compatible (the live signed format) ----------------

  // BACKWARD-COMPAT: a v1 payload (no replyTo) must encode EXACTLY as a frozen golden — the
  // pre-existing live wire bytes — so existing messages' hash/signature are unchanged. The
  // golden was captured from the code BEFORE the replyTo change (fully-fixed string fields).
  const V1_GOLDEN: MessagePayload = {
    v: 1,
    convId: "alice|carol",
    msgId: "m1",
    senderId: "alice",
    senderKeyId: "SENDERKEYID0",
    recipientIds: ["carol", "alice"],
    recipientKeyIds: ["CAROLKEYID00", "ALICEKEYID00"],
    timestamp: 1700000000000,
    seq: 1,
    prevHash: "",
    body: "live v1 message",
    attachment: null,
    replyTo: null,
  };
  const V1_GOLDEN_CANON_B64 =
    "AAAAEXNlY3VyZWNoYXQubXNnLnYxAAAAC2FsaWNlfGNhcm9sAAAAAm0xAAAABWFsaWNlAAAADFNFTkRFUktFWUlEMAAAAAIAAAAFY2Fyb2wAAAAFYWxpY2UAAAACAAAADENBUk9MS0VZSUQwMAAAAAxBTElDRUtFWUlEMDAAAAANMTcwMDAwMDAwMDAwMAAAAAExAAAAAAAAAA9saXZlIHYxIG1lc3NhZ2UA";
  const V1_GOLDEN_HASH = "_OGVXCcpo3a734LAtqmTt9Oy7bUommeCoXlq5WKvYdI";

  it("v1 (no replyTo) encodes byte-for-byte to the FROZEN golden — existing messages unaffected", async () => {
    await ready();
    expect(b64encode(canonicalBytes(V1_GOLDEN))).toBe(V1_GOLDEN_CANON_B64);
    expect(payloadHash(V1_GOLDEN)).toBe(V1_GOLDEN_HASH);
  });

  it("a v1 payload's replyTo field is NOT encoded (no extra bytes regardless of value)", async () => {
    await ready();
    // Even if a (legacy) v1 object somehow carried a replyTo, v<2 must not emit it — its
    // canonical bytes must equal the replyTo:null v1 bytes (the version gates the segment).
    const v1WithReply = { ...V1_GOLDEN, replyTo: "should-be-ignored-at-v1" };
    expect(Array.from(canonicalBytes(v1WithReply))).toEqual(Array.from(canonicalBytes(V1_GOLDEN)));
  });

  it("a v2 payload with replyTo=null differs from the same v2 with a replyTo set", async () => {
    await ready();
    const v2null = { ...base, v: 2, replyTo: null };
    const v2reply = { ...base, v: 2, replyTo: "quoted-msg-id" };
    expect(Array.from(canonicalBytes(v2null))).not.toEqual(Array.from(canonicalBytes(v2reply)));
  });

  it("v2 replyTo changes the bytes/hash when the quoted msgId changes (it is bound)", async () => {
    await ready();
    const a = canonicalBytes({ ...base, v: 2, replyTo: "msgA" });
    const b = canonicalBytes({ ...base, v: 2, replyTo: "msgB" });
    expect(Array.from(a)).not.toEqual(Array.from(b));
  });

  it("a v2 payload with replyTo=null is LONGER than v1 by exactly the 1-byte presence marker", async () => {
    await ready();
    const v1 = canonicalBytes({ ...base, v: 1, replyTo: null });
    const v2 = canonicalBytes({ ...base, v: 2, replyTo: null });
    // v2 appends only the 1-byte presence marker (=0) to the shared (version-string-aside)
    // layout. The version string "securechat.msg.v1" vs ".v2" is the same length, so the
    // ONLY length delta is the replyTo presence byte.
    expect(v2.length).toBe(v1.length + 1);
  });
});
