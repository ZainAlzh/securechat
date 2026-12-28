import { describe, it, expect } from "vitest";
import { validatePasswordStrength } from "../password_policy";

describe("validatePasswordStrength", () => {
  it("rejects shorter than 8 characters", () => {
    expect(validatePasswordStrength("aB3$x")).toEqual({ ok: false, reason: "Use at least 8 characters." });
  });
  it("rejects when there is no number", () => {
    expect(validatePasswordStrength("password!")).toEqual({ ok: false, reason: "Include at least one number." });
  });
  it("rejects when there is no special character", () => {
    expect(validatePasswordStrength("password1")).toEqual({ ok: false, reason: "Include at least one special character." });
  });
  it("accepts 8+ chars with a number and a special character", () => {
    expect(validatePasswordStrength("passw0rd!")).toEqual({ ok: true });
  });
  it("checks length before the other rules", () => {
    // too short AND missing number/special -> length reason wins (single clean message)
    expect(validatePasswordStrength("a$")).toEqual({ ok: false, reason: "Use at least 8 characters." });
  });
  it("does NOT count whitespace as the special character", () => {
    // 10 chars, has a digit, but the only non-alphanumeric is a space -> still rejected
    expect(validatePasswordStrength("password 1")).toEqual({ ok: false, reason: "Include at least one special character." });
  });
});
