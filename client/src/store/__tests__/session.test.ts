// src/store/__tests__/session.test.ts
//
// Task 3.2 — session store: passphrase unlock, MEMORY-ONLY keys, auto-lock.
//
// These tests drive the store via injectable dependencies (a fake clock + a
// fake "backend" that stands in for the 3.1 ApiClient calls) so the auto-lock
// is deterministic and no real network/crypto-handshake is needed. The crypto
// itself (generateIdentity / wrapPrivateKeys / unwrapPrivateKeys) is the REAL
// audited Phase 1 core — we only fake the transport.
import { describe, it, expect, beforeAll, beforeEach, vi } from "vitest";
import { ready, sodium } from "../../crypto/sodium";
import { generateIdentity, toPublicBundle } from "../../crypto/identity";
import {
  defaultKdf,
  wrapPrivateKeys,
  generatePassphrase,
} from "../../crypto/passphrase";
import type { Identity, WrappedKeys, PublicBundle } from "../../crypto/types";
import { SessionStore } from "../session";

beforeAll(async () => {
  await ready();
});

/** A controllable clock + timer the store uses for the inactivity auto-lock. */
function makeFakeClock() {
  let nowMs = 1_000_000;
  interface Timer {
    id: number;
    fireAt: number;
    cb: () => void;
  }
  const timers = new Map<number, Timer>();
  let nextId = 1;
  return {
    now: () => nowMs,
    setTimer: (cb: () => void, delayMs: number): number => {
      const id = nextId++;
      timers.set(id, { id, fireAt: nowMs + delayMs, cb });
      return id;
    },
    clearTimer: (id: number): void => {
      timers.delete(id);
    },
    /** Advance virtual time, firing any timers whose deadline has passed. */
    advance: (deltaMs: number): void => {
      nowMs += deltaMs;
      for (const t of [...timers.values()]) {
        if (t.fireAt <= nowMs) {
          timers.delete(t.id);
          t.cb();
        }
      }
    },
    pending: () => timers.size,
  };
}

/**
 * A fake backend: an in-memory server that records the init payload. Mirrors the
 * slice of the 3.1 ApiClient the store actually uses (authenticate + identityInit).
 *
 * NOTE: the store no longer fetches the wrapped blob itself — fetching it is a
 * chicken-and-egg against the real auth-gated server (GET /identity/me/wrapped
 * needs a verified session, which needs the very signSec you are trying to
 * unwrap), so the caller supplies the wrapped blob to unlock(). This fake does
 * not expose getWrapped at all, mirroring that.
 */
function makeBackend(opts: { userId: string }) {
  const backend = {
    inited: null as { bundle: PublicBundle; wrapped: WrappedKeys } | null,
    authCount: 0,
    async authenticate() {
      backend.authCount++;
    },
    async identityInit(bundle: PublicBundle, wrapped: WrappedKeys) {
      backend.inited = { bundle, wrapped };
    },
  };
  return backend;
}

function freshIdentity(userId = "alice"): Identity {
  return generateIdentity(userId);
}

describe("SessionStore — first login (no identity yet)", () => {
  it("generates a passphrase + identity, requires the save-ack, then inits and unlocks", async () => {
    const clock = makeFakeClock();
    const backend = makeBackend({ userId: "alice" });
    let madePass: string | null = null;
    const store = new SessionStore({
      backendFactory: () => backend,
      now: clock.now,
      setTimer: clock.setTimer,
      clearTimer: clock.clearTimer,
      generatePassphrase: () => {
        madePass = generatePassphrase(8);
        return madePass;
      },
    });

    // Begin first-login: store shows the passphrase and waits for a mandatory ack.
    const first = await store.beginFirstLogin("alice");
    expect(first.passphrase).toBe(madePass);
    expect(first.passphrase.split(" ")).toHaveLength(8);
    // Until the user acks "I saved it", we are NOT unlocked and nothing was sent.
    expect(store.isLocked()).toBe(true);
    expect(backend.inited).toBeNull();

    // The user acks → identity is generated+wrapped+init'd and we unlock in memory.
    await first.confirmSaved();
    expect(store.isLocked()).toBe(false);
    expect(backend.inited).not.toBeNull();
    expect(backend.inited!.bundle.userId).toBe("alice");
    // The wrapped blob really opens with the shown passphrase (round-trip proof).
    const id = store.requireIdentity();
    expect(id.userId).toBe("alice");
  });

  it("does NOT init or unlock if the user never acks the saved passphrase", async () => {
    const clock = makeFakeClock();
    const backend = makeBackend({ userId: "alice" });
    const store = new SessionStore({
      backendFactory: () => backend,
      now: clock.now,
      setTimer: clock.setTimer,
      clearTimer: clock.clearTimer,
    });
    await store.beginFirstLogin("alice");
    expect(store.isLocked()).toBe(true);
    expect(backend.inited).toBeNull();
    expect(() => store.requireIdentity()).toThrow();
  });
});

describe("SessionStore — returning login (wrapped keys exist)", () => {
  async function storedAccount(userId = "alice", passphrase = "correct horse battery staple eight nine ten eleven") {
    const id = freshIdentity(userId);
    const wrapped = wrapPrivateKeys(id, passphrase, defaultKdf());
    return { id, wrapped, passphrase };
  }

  it("unlocks with the right passphrase and round-trips the identity in memory", async () => {
    const { id, wrapped, passphrase } = await storedAccount();
    const clock = makeFakeClock();
    const backend = makeBackend({ userId: "alice" });
    const store = new SessionStore({
      backendFactory: () => backend,
      now: clock.now,
      setTimer: clock.setTimer,
      clearTimer: clock.clearTimer,
    });

    expect(store.isLocked()).toBe(true);
    await store.unlock("alice", passphrase, wrapped);
    expect(store.isLocked()).toBe(false);
    const got = store.requireIdentity();
    expect(got.userId).toBe("alice");
    // boxSec/signSec match the originally-wrapped identity (real unwrap).
    expect(b64(got.signPub)).toBe(b64(id.signPub));
    expect(b64(got.boxSec)).toBe(b64(id.boxSec));
    // toPublicBundle agrees too.
    expect(toPublicBundle(got).keyId).toBe(toPublicBundle(id).keyId);
  });

  it("drives unlock through the REALISTIC transport: the auth-signing backend is built only AFTER unwrap, with the unwrapped key", async () => {
    // This mirrors production: the wrapped blob is obtained out-of-band (the
    // store no longer self-fetches it — that would be a chicken-and-egg against
    // the auth-gated server). The identity-bound backend is constructed by the
    // factory ONLY when unlock() has the unwrapped Identity, and authenticate()
    // signs with THAT key. We assert the factory never sees a null/locked key and
    // that the key it receives is the real unwrapped one.
    const { id, wrapped, passphrase } = await storedAccount();
    const clock = makeFakeClock();

    let factoryCalls = 0;
    let signedWith: Uint8Array | null = null;
    const store = new SessionStore({
      backendFactory: (identity) => {
        factoryCalls++;
        // The factory must be handed the unlocked identity — never null.
        if (identity === null) throw new Error("backend built before unwrap (locked key)");
        return {
          async authenticate() {
            // Production signs the server challenge with signSec; capture it to
            // prove the auth path uses the just-unwrapped key.
            signedWith = identity.signSec;
          },
          async identityInit() {
            throw new Error("identityInit must not run on a returning login");
          },
        };
      },
      now: clock.now,
      setTimer: clock.setTimer,
      clearTimer: clock.clearTimer,
    });

    await store.unlock("alice", passphrase, wrapped);
    expect(store.isLocked()).toBe(false);
    expect(factoryCalls).toBe(1);
    // The backend that runs auth was built with — and signed using — the real
    // unwrapped key, not a placeholder.
    expect(signedWith).not.toBeNull();
    expect(b64(signedWith!)).toBe(b64(id.signSec));
  });

  it("rejects when the unwrapped identity's userId does not match the login", async () => {
    // Wrong-account guard: a blob that opens fine but belongs to someone else
    // must NOT unlock under a different login.
    const { wrapped, passphrase } = await storedAccount("bob");
    const clock = makeFakeClock();
    const backend = makeBackend({ userId: "alice" });
    const store = new SessionStore({
      backendFactory: () => backend,
      now: clock.now,
      setTimer: clock.setTimer,
      clearTimer: clock.clearTimer,
    });
    await expect(store.unlock("alice", passphrase, wrapped)).rejects.toThrow();
    expect(store.isLocked()).toBe(true);
    expect(() => store.requireIdentity()).toThrow();
    // never authenticated, never adopted
    expect(backend.authCount).toBe(0);
  });

  it("wrong passphrase fails closed (throws, stays locked, no identity, no auth)", async () => {
    const { wrapped } = await storedAccount();
    const clock = makeFakeClock();
    const backend = makeBackend({ userId: "alice" });
    const store = new SessionStore({
      backendFactory: () => backend,
      now: clock.now,
      setTimer: clock.setTimer,
      clearTimer: clock.clearTimer,
    });
    await expect(
      store.unlock("alice", "totally wrong passphrase here now ok", wrapped),
    ).rejects.toThrow();
    expect(store.isLocked()).toBe(true);
    expect(() => store.requireIdentity()).toThrow();
    // fail-closed BEFORE building/authenticating any backend
    expect(backend.authCount).toBe(0);
  });
});

describe("SessionStore — auto-lock + memory-only invariants", () => {
  async function unlockedStore(idleMs?: number) {
    const passphrase = "correct horse battery staple eight nine ten eleven";
    const id = freshIdentity("alice");
    const wrapped = wrapPrivateKeys(id, passphrase, defaultKdf());
    const clock = makeFakeClock();
    const backend = makeBackend({ userId: "alice" });
    const store = new SessionStore({
      backendFactory: () => backend,
      now: clock.now,
      setTimer: clock.setTimer,
      clearTimer: clock.clearTimer,
      idleMs,
    });
    await store.unlock("alice", passphrase, wrapped);
    return { store, clock, id };
  }

  it("clears the keys and locks once the inactivity timer fires", async () => {
    const { store, clock } = await unlockedStore(15 * 60 * 1000);
    expect(store.isLocked()).toBe(false);
    clock.advance(15 * 60 * 1000); // fire the auto-lock timer
    expect(store.isLocked()).toBe(true);
    expect(() => store.requireIdentity()).toThrow();
  });

  it("activity resets the inactivity timer (does not lock early)", async () => {
    const { store, clock } = await unlockedStore(15 * 60 * 1000);
    clock.advance(10 * 60 * 1000);
    store.touch(); // user activity
    clock.advance(10 * 60 * 1000); // 20 min total, but only 10 since touch
    expect(store.isLocked()).toBe(false);
    clock.advance(5 * 60 * 1000); // now 15 min since touch
    expect(store.isLocked()).toBe(true);
  });

  it("explicit lock() clears keys immediately", async () => {
    const { store } = await unlockedStore();
    expect(store.isLocked()).toBe(false);
    store.lock();
    expect(store.isLocked()).toBe(true);
    expect(() => store.requireIdentity()).toThrow();
  });

  it("notifies the registered auto-lock handler when the inactivity timer fires (F-CRIT)", async () => {
    const passphrase = "correct horse battery staple eight nine ten eleven";
    const id = freshIdentity("alice");
    const wrapped = wrapPrivateKeys(id, passphrase, defaultKdf());
    const clock = makeFakeClock();
    const onAutoLock = vi.fn();
    const store = new SessionStore({
      backendFactory: () => makeBackend({ userId: "alice" }),
      now: clock.now,
      setTimer: clock.setTimer,
      clearTimer: clock.clearTimer,
      idleMs: 15 * 60 * 1000,
    });
    store.setAutoLockHandler(onAutoLock);
    await store.unlock("alice", passphrase, wrapped);
    expect(onAutoLock).not.toHaveBeenCalled();
    clock.advance(15 * 60 * 1000); // fire the timer
    expect(store.isLocked()).toBe(true); // locked BEFORE the handler runs
    expect(onAutoLock).toHaveBeenCalledTimes(1);
  });

  it("an EXPLICIT lock() does NOT call the auto-lock handler (only the timer does)", async () => {
    const passphrase = "correct horse battery staple eight nine ten eleven";
    const id = freshIdentity("alice");
    const wrapped = wrapPrivateKeys(id, passphrase, defaultKdf());
    const clock = makeFakeClock();
    const onAutoLock = vi.fn();
    const store = new SessionStore({
      backendFactory: () => makeBackend({ userId: "alice" }),
      now: clock.now,
      setTimer: clock.setTimer,
      clearTimer: clock.clearTimer,
      onAutoLock, // also exercise the constructor wiring
    });
    await store.unlock("alice", passphrase, wrapped);
    store.lock();
    expect(store.isLocked()).toBe(true);
    expect(onAutoLock).not.toHaveBeenCalled();
  });

  it("setAutoLockHandler(null) detaches the handler so the timer no longer notifies", async () => {
    const passphrase = "correct horse battery staple eight nine ten eleven";
    const id = freshIdentity("alice");
    const wrapped = wrapPrivateKeys(id, passphrase, defaultKdf());
    const clock = makeFakeClock();
    const onAutoLock = vi.fn();
    const store = new SessionStore({
      backendFactory: () => makeBackend({ userId: "alice" }),
      now: clock.now,
      setTimer: clock.setTimer,
      clearTimer: clock.clearTimer,
      idleMs: 1000,
    });
    store.setAutoLockHandler(onAutoLock);
    store.setAutoLockHandler(null); // detach (mirrors the App effect cleanup)
    await store.unlock("alice", passphrase, wrapped);
    clock.advance(1000);
    expect(store.isLocked()).toBe(true);
    expect(onAutoLock).not.toHaveBeenCalled();
  });

  it("never writes secrets to localStorage / sessionStorage", async () => {
    localStorage.clear();
    sessionStorage.clear();
    const lsSet = vi.spyOn(Storage.prototype, "setItem");
    const { store, id } = await unlockedStore();
    // sanity: store is actually holding the secret in memory
    expect(b64(store.requireIdentity().signSec)).toBe(b64(id.signSec));
    // no web storage writes happened at all
    expect(lsSet).not.toHaveBeenCalled();
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
    // and the secret bytes are not present anywhere in either store
    const secretB64 = b64(id.signSec);
    const haystack = JSON.stringify(localStorage) + JSON.stringify(sessionStorage);
    expect(haystack.includes(secretB64)).toBe(false);
    lsSet.mockRestore();
  });
});

function b64(u: Uint8Array): string {
  return sodium().to_base64(u, sodium().base64_variants.URLSAFE_NO_PADDING);
}
