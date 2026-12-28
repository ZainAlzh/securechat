// src/test/setup.ts
//
// Vitest global setup (jsdom). Polyfills the two browser APIs the device-bound
// quick-unlock feature needs but that jsdom does NOT provide:
//
//   * window.indexedDB  — backed by fake-indexeddb (an in-memory IDB that round-trips
//     a STRUCTURED-CLONED CryptoKey, including a NON-EXTRACTABLE AES-GCM key, exactly
//     as a real browser's IndexedDB does — so the device-binding test is faithful).
//   * crypto.subtle     — backed by Node's WebCrypto (node:crypto webcrypto). It
//     honours `extractable:false` (exportKey/wrapKey throw), which is the load-bearing
//     property of the device key, so the non-extractability test is real.
//
// This file is referenced by vitest.config.ts `test.setupFiles`. It runs ONCE per test
// worker before any test module. The existing 212 tests are unaffected: they touch
// neither indexedDB nor crypto.subtle, and we only ADD globals (never override an
// existing one).
import { afterEach } from "vitest";
import { IDBFactory, IDBKeyRange } from "fake-indexeddb";
import { webcrypto } from "node:crypto";

// --- crypto.subtle (WebCrypto) ------------------------------------------------
// jsdom exposes `crypto.getRandomValues` but NOT `crypto.subtle`. Patch subtle in
// without replacing the whole crypto object (so getRandomValues stays jsdom's).
const g = globalThis as unknown as {
  crypto?: Crypto;
  indexedDB?: IDBFactory;
  IDBKeyRange?: typeof IDBKeyRange;
};

if (g.crypto === undefined) {
  // Extremely defensive — jsdom always provides crypto, but keep this faithful.
  Object.defineProperty(g, "crypto", { value: webcrypto, configurable: true });
} else if ((g.crypto as Crypto).subtle === undefined) {
  Object.defineProperty(g.crypto, "subtle", {
    value: webcrypto.subtle,
    configurable: true,
  });
}

// --- IndexedDB ----------------------------------------------------------------
// A FRESH IDBFactory before each test gives every test an isolated, empty database
// surface (no cross-test leakage of device records), which matters for the
// "forget device wipes everything" and "no plaintext at rest" assertions.
function freshIndexedDb(): void {
  g.indexedDB = new IDBFactory();
  g.IDBKeyRange = IDBKeyRange;
}
freshIndexedDb();
afterEach(() => {
  freshIndexedDb();
});
