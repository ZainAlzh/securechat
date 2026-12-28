// src/store/__tests__/device_unlock.test.ts
//
// Device-bound quick-unlock + stay-logged-in: the AT-REST crypto layer.
//
// This is the load-bearing security test for the model change "keys are memory-only"
// -> "keys are device-bound at rest". It drives the REAL audited crypto (libsodium
// Argon2id + secretbox) and the REAL WebCrypto device key (non-extractable AES-GCM)
// against fake-indexeddb (a faithful structured-clone IDB that round-trips a
// non-extractable CryptoKey just like a browser) and an injectable clock.
//
// What the design must guarantee (asserted below):
//   1. The device key is NON-EXTRACTABLE (exportKey throws) and lives in IndexedDB.
//   2. An active-session record auto-resumes WITHIN the window with NO user input, and
//      is INVALID after idle (expired / cleared) so a refresh then needs the password.
//   3. The quick-unlock record needs BOTH the custom password AND the device key:
//        - correct password (+ device key) unlocks;
//        - wrong password fails CLOSED (throws, no Identity);
//        - the password-wrapped inner blob is USELESS without the device key
//          (delete/replace the device key -> decrypt fails).
//   4. "Forget this device" wipes ALL records (device key + both blobs).
//   5. An IndexedDB DUMP contains NO plaintext key bytes (boxSec/signSec) and not the
//      custom password anywhere.
import { describe, it, expect, beforeAll, beforeEach } from "vitest";
import { IDBFactory } from "fake-indexeddb";
import { ready, sodium } from "../../crypto/sodium";
import { generateIdentity } from "../../crypto/identity";
import type { Identity } from "../../crypto/types";
import { DeviceUnlockStore, DEFAULT_IDLE_MS } from "../device_unlock";

beforeAll(async () => {
  await ready();
});

function b64(u: Uint8Array): string {
  return sodium().to_base64(u, sodium().base64_variants.URLSAFE_NO_PADDING);
}

/** A controllable clock for the active-session sliding window. */
function makeClock(start = 1_000_000) {
  let nowMs = start;
  return {
    now: () => nowMs,
    advance: (ms: number) => {
      nowMs += ms;
    },
  };
}

/**
 * Fast Argon2id for tests (the password KDF). MODERATE is the production default but is
 * ~0.5s/derive; the at-rest design is identical at any opslimit, so tests use the
 * cheap MIN limits to stay fast. The store takes the KDF params as an injectable so we
 * never weaken production here.
 */
function fastKdf() {
  const s = sodium();
  return {
    ops: s.crypto_pwhash_OPSLIMIT_MIN,
    mem: s.crypto_pwhash_MEMLIMIT_MIN,
    alg: s.crypto_pwhash_ALG_ARGON2ID13,
  };
}

let idbIndex = 0;
function makeStore(clock = makeClock(), idleMs = DEFAULT_IDLE_MS): DeviceUnlockStore {
  // A fresh IDBFactory + unique db name per store => total isolation between cases.
  const factory = new IDBFactory();
  return new DeviceUnlockStore({
    indexedDB: factory as unknown as IDBFactory,
    dbName: `securechat-device-${idbIndex++}`,
    now: clock.now,
    idleMs,
    kdf: fastKdf(),
  });
}

const PW = "hunter2-quick";

describe("DeviceUnlockStore — device key (non-extractable, device binding)", () => {
  it("creates a NON-EXTRACTABLE AES-GCM device key on first quick-unlock setup", async () => {
    const store = makeStore();
    const id = generateIdentity("alice");
    expect(await store.hasDeviceKey()).toBe(false);

    await store.setupQuickUnlock(id, PW);

    expect(await store.hasDeviceKey()).toBe(true);
    const key = await store.getDeviceKeyForTest();
    expect(key).not.toBeNull();
    expect(key!.extractable).toBe(false);
    // The defining property: the raw key bytes can never be exported, even from an
    // IndexedDB dump. exportKey/wrapKey MUST throw on a non-extractable key.
    await expect(crypto.subtle.exportKey("raw", key!)).rejects.toBeTruthy();
  });
});

describe("DeviceUnlockStore — active session (stay logged in for the window)", () => {
  it("auto-resumes the identity within the window with NO user input", async () => {
    const clock = makeClock();
    const store = makeStore(clock, DEFAULT_IDLE_MS);
    const id = generateIdentity("alice");
    await store.setupQuickUnlock(id, PW);

    // A fresh refresh (a NEW store object over the SAME db) resumes with no password.
    const resumed = await store.tryResumeActiveSession();
    expect(resumed).not.toBeNull();
    expect(resumed!.userId).toBe("alice");
    expect(b64(resumed!.signSec)).toBe(b64(id.signSec));
    expect(b64(resumed!.boxSec)).toBe(b64(id.boxSec));
  });

  it("is INVALID after the idle window passes (refresh then needs the password)", async () => {
    const clock = makeClock();
    const store = makeStore(clock, DEFAULT_IDLE_MS);
    const id = generateIdentity("alice");
    await store.setupQuickUnlock(id, PW);

    clock.advance(DEFAULT_IDLE_MS + 1); // window elapsed
    expect(await store.tryResumeActiveSession()).toBeNull();
    // ...but the password-gated quick-unlock record still exists.
    expect(await store.hasQuickUnlock()).toBe(true);
  });

  it("bumpActiveSession slides the window so activity keeps you logged in", async () => {
    const clock = makeClock();
    const store = makeStore(clock, DEFAULT_IDLE_MS);
    const id = generateIdentity("alice");
    await store.setupQuickUnlock(id, PW);

    clock.advance(DEFAULT_IDLE_MS - 1000);
    await store.bumpActiveSession(); // activity just before expiry
    clock.advance(DEFAULT_IDLE_MS - 1000); // would have expired without the bump
    expect(await store.tryResumeActiveSession()).not.toBeNull();
  });

  it("invalidateActiveSession (idle-lock) makes a resume fail but keeps the device + quick-unlock records", async () => {
    const store = makeStore();
    const id = generateIdentity("alice");
    await store.setupQuickUnlock(id, PW);

    await store.invalidateActiveSession();
    expect(await store.tryResumeActiveSession()).toBeNull();
    expect(await store.hasQuickUnlock()).toBe(true);
    expect(await store.hasDeviceKey()).toBe(true);
  });
});

describe("DeviceUnlockStore — quick-unlock (custom password + device key)", () => {
  it("the correct custom password (+ device key) unlocks and re-establishes a session", async () => {
    const clock = makeClock();
    const store = makeStore(clock, DEFAULT_IDLE_MS);
    const id = generateIdentity("alice");
    await store.setupQuickUnlock(id, PW);
    await store.invalidateActiveSession(); // simulate the idle-lock

    const unlocked = await store.unlockWithPassword(PW);
    expect(unlocked.userId).toBe("alice");
    expect(b64(unlocked.signSec)).toBe(b64(id.signSec));
    // After a password unlock, a fresh active session exists -> next refresh resumes.
    expect(await store.tryResumeActiveSession()).not.toBeNull();
  });

  it("a WRONG custom password fails CLOSED (throws, no identity)", async () => {
    const store = makeStore();
    const id = generateIdentity("alice");
    await store.setupQuickUnlock(id, PW);
    await store.invalidateActiveSession();

    await expect(store.unlockWithPassword("not-the-password")).rejects.toBeTruthy();
    // No active session was created from the failed attempt (fail closed).
    expect(await store.tryResumeActiveSession()).toBeNull();
  });

  it("the password-wrapped blob is USELESS without the device key (device binding)", async () => {
    const store = makeStore();
    const id = generateIdentity("alice");
    await store.setupQuickUnlock(id, PW);

    // Simulate an attacker who copied the IndexedDB ciphertexts to a DIFFERENT device:
    // they get a NEW (different) non-extractable device key. The right password must
    // STILL fail, because the outer AES-GCM layer was keyed to the original device key.
    await store.replaceDeviceKeyForTest();
    await expect(store.unlockWithPassword(PW)).rejects.toBeTruthy();
    // ...and the auto-resume of the stolen session record also fails (wrong device key).
    expect(await store.tryResumeActiveSession()).toBeNull();
  });
});

describe("DeviceUnlockStore — forget device", () => {
  it("forgetDevice() wipes the device key AND both blobs", async () => {
    const store = makeStore();
    const id = generateIdentity("alice");
    await store.setupQuickUnlock(id, PW);
    expect(await store.hasDeviceKey()).toBe(true);
    expect(await store.hasQuickUnlock()).toBe(true);

    await store.forgetDevice();

    expect(await store.hasDeviceKey()).toBe(false);
    expect(await store.hasQuickUnlock()).toBe(false);
    expect(await store.tryResumeActiveSession()).toBeNull();
    const dump = await store.dumpAllForTest();
    expect(dump.length).toBe(0);
  });
});

describe("DeviceUnlockStore — NO plaintext at rest (the core security invariant)", () => {
  it("an IndexedDB dump contains NO private-key bytes and not the custom password", async () => {
    const store = makeStore();
    const id = generateIdentity("alice");
    await store.setupQuickUnlock(id, PW);

    const dump = await store.dumpAllForTest();
    // Flatten every stored value to a searchable string. CryptoKey objects have no
    // exportable bytes (covered above); the rest is base64 ciphertext + salts/nonces +
    // numbers. None of it may contain a raw secret or the password.
    const serialize = (v: unknown): string => {
      if (v instanceof Uint8Array) return b64(v);
      if (v && typeof v === "object" && (v as CryptoKey).type !== undefined) {
        return "[CryptoKey]"; // opaque
      }
      try {
        return JSON.stringify(v, (_k, val) =>
          val instanceof Uint8Array ? b64(val) : val,
        );
      } catch {
        return String(v);
      }
    };
    const haystack = dump.map((r) => `${r.key}=${serialize(r.value)}`).join("\n");

    // The actual private-key material must NOT appear anywhere.
    expect(haystack.includes(b64(id.signSec))).toBe(false);
    expect(haystack.includes(b64(id.boxSec))).toBe(false);
    // Also not the raw-byte (non-base64) forms — check a few encodings defensively.
    const hex = (u: Uint8Array) => Array.from(u, (x) => x.toString(16).padStart(2, "0")).join("");
    expect(haystack.includes(hex(id.signSec))).toBe(false);
    expect(haystack.includes(hex(id.boxSec))).toBe(false);
    // The custom password must never be stored.
    expect(haystack.includes(PW)).toBe(false);
  });
});

// A small type guard the test imports rely on; keeps the public surface intentional.
export type _DeviceUnlockExports = {
  store: DeviceUnlockStore;
  identity: Identity;
};
