// src/crypto/b64.ts
import { sodium } from "./sodium";

const VARIANT = () => sodium().base64_variants.URLSAFE_NO_PADDING;

export function b64encode(bytes: Uint8Array): string {
  return sodium().to_base64(bytes, VARIANT());
}

export function b64decode(s: string): Uint8Array {
  return sodium().from_base64(s, VARIANT());
}
