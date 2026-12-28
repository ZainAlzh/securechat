// src/crypto/sodium.ts
import _sodium from "libsodium-wrappers-sumo";

let _ready: Promise<void> | null = null;

/** Resolves once libsodium's wasm is initialized. Safe to call many times. */
export function ready(): Promise<void> {
  if (!_ready) _ready = _sodium.ready;
  return _ready;
}

/** Access the initialized sodium API. Call `await ready()` first. */
export function sodium(): typeof _sodium {
  return _sodium;
}
