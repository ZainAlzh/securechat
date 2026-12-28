// src/crypto/__tests__/attachment.test.ts
import { describe, it, expect } from "vitest";
import { ready, sodium } from "../sodium";
import { encryptAttachment, decryptAttachment } from "../attachment";

describe("attachment", () => {
  it("round-trips image bytes and binds the hash", async () => {
    await ready();
    const img = sodium().randombytes_buf(50_000); // pretend JPEG bytes
    const enc = encryptAttachment(img);
    expect(enc.size).toBe(enc.ciphertext.length);
    const out = decryptAttachment(enc.ciphertext, enc.key, enc.nonce, enc.hash);
    expect(Array.from(out)).toEqual(Array.from(img));
  });

  it("uses a fresh random key+nonce per call (never reused)", async () => {
    await ready();
    const img = sodium().randombytes_buf(1000);
    const a = encryptAttachment(img);
    const b = encryptAttachment(img);
    expect(a.key).not.toBe(b.key);
    expect(a.nonce).not.toBe(b.nonce);
    expect(a.hash).not.toBe(b.hash); // different nonce => different ciphertext => different hash
  });

  it("a swapped/corrupted blob is rejected (auth + hash)", async () => {
    await ready();
    const img = sodium().randombytes_buf(1000);
    const enc = encryptAttachment(img);
    const corrupt = new Uint8Array(enc.ciphertext);
    corrupt[0] = corrupt[0]! ^ 0xff;
    expect(() => decryptAttachment(corrupt, enc.key, enc.nonce, enc.hash)).toThrow();
  });

  it("wrong hash binding is rejected even if the ciphertext would decrypt", async () => {
    await ready();
    const img = sodium().randombytes_buf(1000);
    const enc = encryptAttachment(img);
    expect(() => decryptAttachment(enc.ciphertext, enc.key, enc.nonce, "AAAA")).toThrow();
  });
});
