// src/crypto/__tests__/identity.test.ts
import { describe, it, expect } from "vitest";
import { ready } from "../sodium";
import { generateIdentity, toPublicBundle } from "../identity";

describe("identity", () => {
  it("generates X25519 + Ed25519 keys of correct size", async () => {
    await ready();
    const id = generateIdentity("alice");
    expect(id.userId).toBe("alice");
    expect(id.boxPub.length).toBe(32);
    expect(id.boxSec.length).toBe(32);
    expect(id.signPub.length).toBe(32);
    expect(id.signSec.length).toBe(64);
  });

  it("publishes only public halves, base64url-encoded", async () => {
    await ready();
    const id = generateIdentity("alice");
    const bundle = toPublicBundle(id);
    expect(bundle.userId).toBe("alice");
    expect(bundle.boxPub).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(bundle.signPub).toMatch(/^[A-Za-z0-9_-]+$/);
    // public bundle must not leak secrets
    expect(JSON.stringify(bundle)).not.toContain("boxSec");
  });

  it("two identities differ", async () => {
    await ready();
    const a = generateIdentity("a");
    const b = generateIdentity("b");
    expect(a.boxPub).not.toEqual(b.boxPub);
  });

  // A5 (spec H2): stable keyId = b64encode(crypto_generichash(8, concat(signPub, boxPub)))
  it("includes a stable, url-safe keyId derived from the public keys", async () => {
    await ready();
    const id = generateIdentity("alice");
    const bundle = toPublicBundle(id);
    expect(bundle.keyId).toBeDefined();
    expect(typeof bundle.keyId).toBe("string");
    expect(bundle.keyId).toMatch(/^[A-Za-z0-9_-]+$/);
  });

  it("recomputes an identical keyId for the same identity", async () => {
    await ready();
    const id = generateIdentity("alice");
    const a = toPublicBundle(id);
    const b = toPublicBundle(id);
    expect(b.keyId).toBe(a.keyId);
  });

  it("produces a different keyId for a different identity", async () => {
    await ready();
    const a = toPublicBundle(generateIdentity("alice"));
    const b = toPublicBundle(generateIdentity("alice"));
    // same userId, different keypairs -> different keyId
    expect(b.keyId).not.toBe(a.keyId);
  });
});
