// src/crypto/__tests__/sodium.test.ts
import { describe, it, expect } from "vitest";
import { ready, sodium } from "../sodium";

describe("sodium ready", () => {
  it("resolves and exposes primitives", async () => {
    await ready();
    expect(typeof sodium().crypto_box_keypair).toBe("function");
    expect(sodium().crypto_box_PUBLICKEYBYTES).toBe(32);
  });
});
