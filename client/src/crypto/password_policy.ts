// Strength policy for the device quick-unlock custom password (NOT the passphrase,
// which is high-entropy generated). Pure + dependency-free so it unit-tests in
// isolation and the UI can render the first failing reason as a hint.
//
// "Special character" = an explicit ASCII punctuation/symbol (NOT whitespace, NOT a
// non-ASCII letter) — so a trailing space or an accented letter cannot satisfy the
// rule. Rule: at least 8 characters, at least one digit, at least one special char.
const SPECIALS = "!@#$%^&*()-_=+[]{};:'\",.<>/?\\|`~";

export function validatePasswordStrength(pw: string): { ok: boolean; reason?: string } {
  if (pw.length < 8) return { ok: false, reason: "Use at least 8 characters." };
  if (!/[0-9]/.test(pw)) return { ok: false, reason: "Include at least one number." };
  if (![...pw].some((c) => SPECIALS.includes(c))) {
    return { ok: false, reason: "Include at least one special character." };
  }
  return { ok: true };
}
