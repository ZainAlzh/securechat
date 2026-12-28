// src/crypto/__tests__/passphrase.test.ts
import { describe, it, expect } from "vitest";
import { ready, sodium } from "../sodium";
import { WORDS } from "../wordlist";
import {
  generatePassphrase,
  deriveWrapKey,
  wrapPrivateKeys,
  unwrapPrivateKeys,
  defaultKdf,
} from "../passphrase";
import { generateIdentity } from "../identity";

describe("passphrase", () => {
  it("wordlist is the full EFF list", () => {
    expect(WORDS.length).toBe(7776);
  });

  it("generates an 8-word phrase from the list", async () => {
    await ready();
    const phrase = generatePassphrase(8);
    const words = phrase.split(" ");
    expect(words.length).toBe(8);
    for (const w of words) expect(WORDS).toContain(w);
  });

  it("wrap/unwrap round-trips the private keys", async () => {
    await ready();
    const id = generateIdentity("alice");
    const phrase = generatePassphrase(8);
    const wrapped = wrapPrivateKeys(id, phrase, defaultKdf());
    const restored = unwrapPrivateKeys(wrapped, phrase);
    expect(Array.from(restored.boxSec)).toEqual(Array.from(id.boxSec));
    expect(Array.from(restored.signSec)).toEqual(Array.from(id.signSec));
    expect(restored.userId).toBe("alice");
  });

  it("wrong passphrase fails closed (throws, never returns wrong keys)", async () => {
    await ready();
    const id = generateIdentity("alice");
    const wrapped = wrapPrivateKeys(id, generatePassphrase(8), defaultKdf());
    expect(() => unwrapPrivateKeys(wrapped, "totally wrong phrase")).toThrow();
  });

  it("the wrapped blob reveals no secret bytes", async () => {
    await ready();
    const id = generateIdentity("alice");
    const wrapped = wrapPrivateKeys(id, generatePassphrase(8), defaultKdf());
    const blob = JSON.stringify(wrapped);
    expect(blob).not.toContain(sodium().to_base64(id.boxSec));
  });

  it("rejects a malicious oversized kdfMem before deriving (DoS guard — A9)", async () => {
    await ready();
    const id = generateIdentity("alice");
    const phrase = generatePassphrase(8);
    const wrapped = wrapPrivateKeys(id, phrase, defaultKdf());
    // Server-supplied params must be clamped: 2 GiB memlimit must be rejected,
    // and rejected BEFORE the expensive crypto_pwhash call.
    const tampered = { ...wrapped, kdfMem: 2 * 1024 * 1024 * 1024 };
    expect(() => unwrapPrivateKeys(tampered, phrase)).toThrow();
  });

  it("deriveWrapKey is deterministic for fixed salt + params", async () => {
    await ready();
    const s = sodium();
    const salt = s.randombytes_buf(s.crypto_pwhash_SALTBYTES);
    const a = deriveWrapKey("correct horse", salt, defaultKdf());
    const b = deriveWrapKey("correct horse", salt, defaultKdf());
    expect(Array.from(a)).toEqual(Array.from(b));
  });
});
