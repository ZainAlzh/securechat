// src/store/device_unlock.ts
//
// Device-bound quick-unlock + "stay logged in" — the AT-REST crypto layer.
//
// THE MODEL CHANGE (owner-approved): SecureChat's keys were memory-only; unlock always
// required the high-entropy passphrase. This module ADDS an optional, device-bound at-
// rest path so that, AFTER a passphrase unlock, the user can:
//   * refresh / reopen within the 15-min active window with NO prompt (auto-resume), and
//   * after idle, re-enter with a short CUSTOM PASSWORD (not the long passphrase).
// The passphrase remains the MASTER / recovery / cross-device secret — this module never
// touches it and is strictly additive.
//
// WHY THIS IS SAFE (the device binding):
//   The trust anchor is a WebCrypto AES-GCM key generated with `extractable:false` and
//   stored as a CryptoKey OBJECT in IndexedDB. Its raw bytes can NEVER be exported — not
//   by us, not by an attacker with a full IndexedDB dump — because the browser/OS holds
//   them outside JS reach. Every at-rest blob is sealed UNDER that key, so an IndexedDB
//   copy alone is useless on any other device. That is what lets a LOW-entropy custom
//   password be acceptable for quick-unlock: it cannot be brute-forced off-device (you
//   would also need the non-extractable device key, which can't leave the device).
//
// THE THREE RECORDS (all in ONE IndexedDB object store; see KEYS below):
//   * deviceKey  — the non-extractable AES-GCM CryptoKey (one per device).
//   * session    — the "stay logged in" record: the serialized Identity, AES-GCM
//                  encrypted UNDER the device key, plus a sliding `expiresAt`. Resumed
//                  with NO user input while `now < expiresAt`. Device-bound.
//   * quickUnlock — the custom-password record: the serialized Identity, first
//                  secretbox-wrapped by an Argon2id key DERIVED FROM THE PASSWORD, then
//                  AES-GCM-wrapped UNDER THE DEVICE KEY. Decryption needs the device key
//                  (outer) AND the password (inner) — layered, so neither alone suffices.
//
// HARD INVARIANT: the ONLY things written here are the non-extractable CryptoKey +
// AES-GCM / secretbox CIPHERTEXTS + salts / nonces / timestamps. NEVER a raw private
// key, NEVER plaintext, NEVER the passphrase or the custom password. (Asserted by the
// "no plaintext at rest" test.)
import { sodium } from "../crypto/sodium";
import { b64encode, b64decode } from "../crypto/b64";
import {
  defaultKdf,
  deriveWrapKey,
  serializeIdentity,
  deserializeIdentity,
  type KdfParams,
} from "../crypto/passphrase";
import type { Identity } from "../crypto/types";

/** The active "stay logged in" window before a refresh requires the custom password. */
export const DEFAULT_IDLE_MS = 15 * 60 * 1000;

const DB_NAME = "securechat-device";
const DB_VERSION = 1;
const STORE = "records";

// Record keys inside the single object store.
const K_DEVICE_KEY = "deviceKey";
const K_SESSION = "session";
const K_QUICK = "quickUnlock";

const AES = "AES-GCM";
const IV_BYTES = 12; // AES-GCM standard nonce length.

/**
 * Return a fresh ArrayBuffer-backed Uint8Array view of `u`. WebCrypto's `BufferSource`
 * type (under TS's ArrayBufferLike typed-array generic) rejects a possibly-SharedArrayBuffer
 * -backed Uint8Array; copying into a plain ArrayBuffer satisfies it and is cheap for our
 * tiny (≤~200-byte) blobs. Pure plumbing — no behavioural effect.
 */
function buf(u: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(u.length);
  out.set(u);
  return out;
}

/** The at-rest active-session record (everything here is ciphertext + a timestamp). */
interface SessionRecord {
  outerIv: string; // base64url AES-GCM iv (device-key layer)
  outerCt: string; // base64url AES-GCM ciphertext of serializeIdentity(id)
  expiresAt: number; // ms epoch; resume valid only while now < expiresAt
}

/**
 * The at-rest quick-unlock record. The Identity is wrapped TWICE:
 *   inner = secretbox(serializeIdentity(id))  under an Argon2id key from the password
 *   outer = AES-GCM(inner)                     under the non-extractable device key
 * So opening it needs the device key (outer) AND the password (inner). Salts/nonces are
 * public; none of these fields is a secret.
 */
interface QuickRecord {
  kdfSalt: string; // base64url Argon2id salt (password layer)
  kdfOps: number;
  kdfMem: number;
  kdfAlg: number;
  innerNonce: string; // base64url secretbox nonce (password layer)
  outerIv: string; // base64url AES-GCM iv (device-key layer)
  outerCt: string; // base64url AES-GCM ciphertext of the secretbox blob
}

export interface DeviceUnlockOptions {
  /** Injectable IndexedDB factory (tests pass fake-indexeddb). Defaults to globalThis. */
  indexedDB?: IDBFactory;
  /** Injectable SubtleCrypto (defaults to globalThis.crypto.subtle). */
  subtle?: SubtleCrypto;
  /** Injectable CSPRNG for the AES-GCM iv (defaults to crypto.getRandomValues). */
  randomBytes?: (n: number) => Uint8Array;
  /** DB name (tests vary it for isolation). */
  dbName?: string;
  /** Injectable clock (defaults to Date.now) for the sliding active-session window. */
  now?: () => number;
  /** Active-session window (default 15 min). */
  idleMs?: number;
  /**
   * Argon2id params for the custom-password layer (default MODERATE — mobile-safe).
   * Tests inject cheap MIN limits; the at-rest design is identical at any opslimit.
   */
  kdf?: KdfParams;
}

/**
 * The device-bound quick-unlock store. Owns the device key + the two at-rest blobs and
 * the IndexedDB I/O. Pure of UI; the session store + App drive it. All methods FAIL
 * CLOSED: a missing record / wrong key / wrong password / corrupt blob throws or returns
 * null and never yields a partial Identity.
 */
export class DeviceUnlockStore {
  private readonly idb: IDBFactory;
  private readonly subtle: SubtleCrypto;
  private readonly randomBytes: (n: number) => Uint8Array;
  private readonly dbName: string;
  private readonly now: () => number;
  private readonly idleMs: number;
  private readonly kdfOverride: KdfParams | null;
  /**
   * Serializes ALL public operations so their IndexedDB transactions never interleave.
   * This makes ordering deterministic — critically, a "forget" that is requested AFTER a
   * racing activity-bump (the same click fires both) runs AFTER that bump completes, so
   * the final state is empty (the bump cannot resurrect a record after the delete). Each
   * op awaits the previous one's settle (success OR failure) before starting.
   */
  private opChain: Promise<unknown> = Promise.resolve();

  /** Run `fn` after all previously-queued ops settle; returns its result. */
  private serialize<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.opChain.then(fn, fn);
    // Keep the chain alive regardless of this op's outcome (swallow for the chain only;
    // the returned promise still rejects to the caller).
    this.opChain = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  constructor(opts: DeviceUnlockOptions = {}) {
    this.idb =
      opts.indexedDB ??
      (globalThis as unknown as { indexedDB?: IDBFactory }).indexedDB!;
    this.subtle = opts.subtle ?? globalThis.crypto.subtle;
    this.randomBytes =
      opts.randomBytes ?? ((n) => globalThis.crypto.getRandomValues(new Uint8Array(n)));
    this.dbName = opts.dbName ?? DB_NAME;
    this.now = opts.now ?? Date.now;
    this.idleMs = opts.idleMs ?? DEFAULT_IDLE_MS;
    this.kdfOverride = opts.kdf ?? null;
  }

  /** True if this browser supports the APIs the feature needs (IndexedDB + WebCrypto). */
  isSupported(): boolean {
    return (
      typeof this.idb !== "undefined" &&
      this.idb !== null &&
      typeof this.subtle !== "undefined" &&
      typeof this.subtle.generateKey === "function"
    );
  }

  // ----- IndexedDB primitives -------------------------------------------------

  private openDb(): Promise<IDBDatabase> {
    return new Promise((resolve, reject) => {
      const req = this.idb.open(this.dbName, DB_VERSION);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(STORE)) db.createObjectStore(STORE);
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  }

  private async idbGet<T>(key: string): Promise<T | undefined> {
    const db = await this.openDb();
    try {
      return await new Promise<T | undefined>((resolve, reject) => {
        const tx = db.transaction(STORE, "readonly");
        const rq = tx.objectStore(STORE).get(key);
        rq.onsuccess = () => resolve(rq.result as T | undefined);
        rq.onerror = () => reject(rq.error);
      });
    } finally {
      db.close();
    }
  }

  private async idbPut(key: string, value: unknown): Promise<void> {
    const db = await this.openDb();
    try {
      await new Promise<void>((resolve, reject) => {
        const tx = db.transaction(STORE, "readwrite");
        tx.objectStore(STORE).put(value, key);
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error);
        tx.onabort = () => reject(tx.error);
      });
    } finally {
      db.close();
    }
  }

  private async idbDelete(keys: string[]): Promise<void> {
    const db = await this.openDb();
    try {
      await new Promise<void>((resolve, reject) => {
        const tx = db.transaction(STORE, "readwrite");
        const os = tx.objectStore(STORE);
        for (const k of keys) os.delete(k);
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error);
        tx.onabort = () => reject(tx.error);
      });
    } finally {
      db.close();
    }
  }

  // ----- device key -----------------------------------------------------------

  async hasDeviceKey(): Promise<boolean> {
    const k = await this.idbGet<CryptoKey>(K_DEVICE_KEY);
    return k != null;
  }

  /**
   * Return the stored non-extractable device key, generating + persisting one on first
   * use. The key is created with `extractable:false`, so its bytes are sealed by the
   * browser/OS and can never be exported (the device-binding anchor).
   */
  private async ensureDeviceKey(): Promise<CryptoKey> {
    const existing = await this.idbGet<CryptoKey>(K_DEVICE_KEY);
    if (existing != null) return existing;
    const key = await this.subtle.generateKey(
      { name: AES, length: 256 },
      /* extractable */ false,
      ["encrypt", "decrypt"],
    );
    await this.idbPut(K_DEVICE_KEY, key);
    return key;
  }

  private async requireDeviceKey(): Promise<CryptoKey> {
    const k = await this.idbGet<CryptoKey>(K_DEVICE_KEY);
    if (k == null) throw new Error("device key missing");
    return k;
  }

  // ----- AES-GCM device-key layer --------------------------------------------

  private async deviceSeal(deviceKey: CryptoKey, plaintext: Uint8Array): Promise<{ iv: string; ct: string }> {
    const iv = this.randomBytes(IV_BYTES);
    const ctBuf = await this.subtle.encrypt({ name: AES, iv: buf(iv) }, deviceKey, buf(plaintext));
    return { iv: b64encode(iv), ct: b64encode(new Uint8Array(ctBuf)) };
  }

  private async deviceOpen(deviceKey: CryptoKey, iv: string, ct: string): Promise<Uint8Array> {
    // AES-GCM is authenticated: a wrong device key or tampered ciphertext throws here
    // (fail closed). The caller never sees a partial result.
    const ptBuf = await this.subtle.decrypt(
      { name: AES, iv: buf(b64decode(iv)) },
      deviceKey,
      buf(b64decode(ct)),
    );
    return new Uint8Array(ptBuf);
  }

  // ----- active session (stay logged in) -------------------------------------

  /**
   * Write/refresh the active-session record: serialize the Identity, AES-GCM-seal it
   * under the device key, and stamp a sliding `expiresAt = now + idleMs`. Resumed with
   * no user input while it has not expired. Device-bound (sealed under the device key).
   */
  writeActiveSession(id: Identity): Promise<void> {
    return this.serialize(() => this.writeActiveSessionImpl(id));
  }

  private async writeActiveSessionImpl(id: Identity): Promise<void> {
    const deviceKey = await this.ensureDeviceKey();
    const raw = serializeIdentity(id);
    let sealed: { iv: string; ct: string };
    try {
      sealed = await this.deviceSeal(deviceKey, raw);
    } finally {
      raw.fill(0);
    }
    const rec: SessionRecord = {
      outerIv: sealed.iv,
      outerCt: sealed.ct,
      expiresAt: this.now() + this.idleMs,
    };
    await this.idbPut(K_SESSION, rec);
  }

  /**
   * Slide the active-session window on user activity: re-stamp `expiresAt` WITHOUT
   * re-encrypting (the ciphertext is unchanged). A no-op if there is no record. We keep
   * the same ciphertext so activity is cheap; the expiry is the only mutable field.
   * Serialized so it can never interleave with a forget/invalidate (no resurrection).
   */
  bumpActiveSession(): Promise<void> {
    return this.serialize(async () => {
      const rec = await this.idbGet<SessionRecord>(K_SESSION);
      if (rec == null) return;
      rec.expiresAt = this.now() + this.idleMs;
      await this.idbPut(K_SESSION, rec);
    });
  }

  /**
   * Try to resume the in-memory Identity from the active-session record with NO user
   * input. Returns null (and does NOT throw) when: there is no record, it has expired,
   * the device key is gone, or the ciphertext does not open under the device key (a
   * stolen IDB copy on another device). On a successful resume it ALSO slides the window
   * so an active user stays logged in. FAILS CLOSED to null on any error.
   */
  tryResumeActiveSession(): Promise<Identity | null> {
    return this.serialize(async () => {
      let rec: SessionRecord | undefined;
      try {
        rec = await this.idbGet<SessionRecord>(K_SESSION);
      } catch {
        return null;
      }
      if (rec == null) return null;
      if (this.now() >= rec.expiresAt) return null; // window elapsed
      let deviceKey: CryptoKey;
      try {
        deviceKey = await this.requireDeviceKey();
      } catch {
        return null;
      }
      let full: Uint8Array | null = null;
      try {
        full = await this.deviceOpen(deviceKey, rec.outerIv, rec.outerCt);
        const id = deserializeIdentity(full);
        // Activity: refresh the sliding window on a successful resume.
        await this.writeActiveSessionImpl(id);
        return id;
      } catch {
        return null; // wrong device key / tampered blob -> fail closed
      } finally {
        if (full) full.fill(0);
      }
    });
  }

  /**
   * Idle-lock: invalidate the active-session record so a refresh after idle requires the
   * custom password. We DELETE it (not just past-date it) so the ciphertext no longer
   * sits at rest at all. The device key + the password-gated quick-unlock record are
   * left intact (those are the point of the feature).
   */
  invalidateActiveSession(): Promise<void> {
    return this.serialize(() => this.idbDelete([K_SESSION]));
  }

  // ----- quick unlock (custom password) --------------------------------------

  hasQuickUnlock(): Promise<boolean> {
    return this.serialize(async () => (await this.idbGet<QuickRecord>(K_QUICK)) != null);
  }

  private kdf(): KdfParams {
    return this.kdfOverride ?? defaultKdf();
  }

  /**
   * Set up quick-unlock for THIS device after a passphrase unlock:
   *   1. ensure the non-extractable device key exists;
   *   2. write the layered quick-unlock record (password inner + device outer);
   *   3. write a fresh active-session record so the user is "stayed logged in" now.
   * The custom password is used ONLY to derive the inner Argon2id key here; it is never
   * stored. Idempotent-ish: calling again re-keys the quick-unlock blob to a new salt.
   */
  setupQuickUnlock(id: Identity, customPassword: string): Promise<void> {
    return this.serialize(async () => {
      const s = sodium();
      const deviceKey = await this.ensureDeviceKey();
      const kdf = this.kdf();

      // INNER (password) layer: secretbox(serializeIdentity) under an Argon2id key.
      const salt = s.randombytes_buf(s.crypto_pwhash_SALTBYTES);
      const pwKey = deriveWrapKey(customPassword, salt, kdf);
      const innerNonce = s.randombytes_buf(s.crypto_secretbox_NONCEBYTES);
      const serialized = serializeIdentity(id);
      let inner: Uint8Array;
      try {
        inner = s.crypto_secretbox_easy(serialized, innerNonce, pwKey);
      } finally {
        s.memzero(pwKey);
        s.memzero(serialized);
      }

      // OUTER (device) layer: AES-GCM(inner) under the non-extractable device key.
      const outer = await this.deviceSeal(deviceKey, inner);

      const rec: QuickRecord = {
        kdfSalt: b64encode(salt),
        kdfOps: kdf.ops,
        kdfMem: kdf.mem,
        kdfAlg: kdf.alg,
        innerNonce: b64encode(innerNonce),
        outerIv: outer.iv,
        outerCt: outer.ct,
      };
      await this.idbPut(K_QUICK, rec);
      await this.writeActiveSessionImpl(id);
    });
  }

  /**
   * Re-establish the session from the custom password (after idle-lock). Peels BOTH
   * layers: AES-GCM-open under the device key (outer), then secretbox-open under the
   * password-derived key (inner). EITHER failing throws (fail closed), so a wrong
   * password OR a missing/wrong device key (a stolen IDB copy) yields no Identity. On
   * success, writes a fresh active-session record so the next refresh auto-resumes.
   */
  unlockWithPassword(customPassword: string): Promise<Identity> {
    return this.serialize(async () => {
      const s = sodium();
      const rec = await this.idbGet<QuickRecord>(K_QUICK);
      if (rec == null) throw new Error("no quick-unlock record on this device");

      // A9-style guard: allowlist the stored KDF params before the expensive crypto_pwhash
      // (defence in depth — these are our own records, but an IDB tamper could bloat them).
      if (rec.kdfAlg !== s.crypto_pwhash_ALG_ARGON2ID13) throw new Error("bad KDF alg");
      if (!Number.isSafeInteger(rec.kdfMem) || rec.kdfMem < 8192 || rec.kdfMem > 512 * 1024 * 1024) {
        throw new Error("KDF memlimit outside allowed bounds");
      }
      if (!Number.isSafeInteger(rec.kdfOps) || rec.kdfOps < 1 || rec.kdfOps > 10) {
        throw new Error("KDF opslimit outside allowed bounds");
      }

      const deviceKey = await this.requireDeviceKey();
      // OUTER: device-key AES-GCM open (throws on wrong device key / tamper).
      const inner = await this.deviceOpen(deviceKey, rec.outerIv, rec.outerCt);
      // INNER: password secretbox open (throws on wrong password).
      const pwKey = deriveWrapKey(customPassword, b64decode(rec.kdfSalt), {
        ops: rec.kdfOps,
        mem: rec.kdfMem,
        alg: rec.kdfAlg,
      });
      let full: Uint8Array | null = null;
      let id: Identity;
      try {
        full = s.crypto_secretbox_open_easy(inner, b64decode(rec.innerNonce), pwKey);
        id = deserializeIdentity(full);
      } finally {
        s.memzero(pwKey);
        if (full) s.memzero(full);
      }
      // Re-establish a fresh active session so the user stays logged in after this unlock.
      await this.writeActiveSessionImpl(id);
      return id;
    });
  }

  // ----- forget device --------------------------------------------------------

  /**
   * "Forget this device" / sign-out-of-device: delete ALL records (the device key + both
   * blobs). The next entry then requires the master passphrase (the existing flow). The
   * non-extractable device key is destroyed with the rest, so even a later IDB undelete
   * of a blob (impossible here, but as a property) could not be opened.
   */
  forgetDevice(): Promise<void> {
    return this.serialize(() => this.idbDelete([K_DEVICE_KEY, K_SESSION, K_QUICK]));
  }

  // ----- test-only introspection ---------------------------------------------
  // These exist so the security tests can assert the at-rest invariants directly. They
  // expose only what is ALREADY at rest (CryptoKey object handle + ciphertext records) —
  // they create no new way to read a secret (the device key stays non-extractable).

  /** TEST-ONLY: the stored device CryptoKey (or null). */
  async getDeviceKeyForTest(): Promise<CryptoKey | null> {
    return (await this.idbGet<CryptoKey>(K_DEVICE_KEY)) ?? null;
  }

  /**
   * TEST-ONLY: simulate moving the records to a DIFFERENT device by overwriting the
   * device key with a fresh, unrelated non-extractable key. The blobs then no longer
   * open (proves device binding).
   */
  async replaceDeviceKeyForTest(): Promise<void> {
    const key = await this.subtle.generateKey({ name: AES, length: 256 }, false, [
      "encrypt",
      "decrypt",
    ]);
    await this.idbPut(K_DEVICE_KEY, key);
  }

  /** TEST-ONLY: dump every stored record (key + value) for the no-plaintext assertion. */
  async dumpAllForTest(): Promise<Array<{ key: string; value: unknown }>> {
    const db = await this.openDb();
    try {
      return await new Promise((resolve, reject) => {
        const tx = db.transaction(STORE, "readonly");
        const os = tx.objectStore(STORE);
        const out: Array<{ key: string; value: unknown }> = [];
        const keysReq = os.getAllKeys();
        keysReq.onsuccess = () => {
          const keys = keysReq.result as IDBValidKey[];
          const valsReq = os.getAll();
          valsReq.onsuccess = () => {
            const vals = valsReq.result as unknown[];
            for (let i = 0; i < keys.length; i++) {
              out.push({ key: String(keys[i]), value: vals[i] });
            }
            resolve(out);
          };
          valsReq.onerror = () => reject(valsReq.error);
        };
        keysReq.onerror = () => reject(keysReq.error);
      });
    } finally {
      db.close();
    }
  }
}
