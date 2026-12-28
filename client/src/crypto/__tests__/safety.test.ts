// src/crypto/__tests__/safety.test.ts
import { describe, it, expect } from "vitest";
import { ready } from "../sodium";
import { generateIdentity, toPublicBundle } from "../identity";
import { safetyNumber } from "../safety";

describe("safety number", () => {
  it("is identical regardless of argument order", async () => {
    await ready();
    const a = toPublicBundle(generateIdentity("alice"));
    const b = toPublicBundle(generateIdentity("carol"));
    expect(safetyNumber(a, b)).toBe(safetyNumber(b, a));
  });

  it("is 60 digits, grouped for reading", async () => {
    await ready();
    const a = toPublicBundle(generateIdentity("alice"));
    const b = toPublicBundle(generateIdentity("carol"));
    const sn = safetyNumber(a, b);
    expect(sn.replace(/\s/g, "")).toMatch(/^\d{60}$/);
  });

  it("changes if either key changes (detects MITM/key swap)", async () => {
    await ready();
    const a = toPublicBundle(generateIdentity("alice"));
    const b = toPublicBundle(generateIdentity("carol"));
    const bSwapped = toPublicBundle(generateIdentity("carol")); // attacker key, same id
    expect(safetyNumber(a, b)).not.toBe(safetyNumber(a, bSwapped));
  });

  it("is deterministic for fixed keys", async () => {
    await ready();
    const a = toPublicBundle(generateIdentity("alice"));
    const b = toPublicBundle(generateIdentity("carol"));
    expect(safetyNumber(a, b)).toBe(safetyNumber(a, b));
  });
});
