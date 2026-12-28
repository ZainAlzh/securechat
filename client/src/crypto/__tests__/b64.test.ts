// src/crypto/__tests__/b64.test.ts
import { describe, it, expect } from "vitest";
import { ready } from "../sodium";
import { b64encode, b64decode } from "../b64";

describe("base64url", () => {
  it("round-trips arbitrary bytes", async () => {
    await ready();
    const bytes = new Uint8Array([0, 1, 2, 250, 255, 128]);
    const s = b64encode(bytes);
    expect(s).not.toContain("+");
    expect(s).not.toContain("/");
    expect(s).not.toContain("=");
    expect(Array.from(b64decode(s))).toEqual(Array.from(bytes));
  });
});
