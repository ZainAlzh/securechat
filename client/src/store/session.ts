// src/store/session.ts
//
// Task 3.2 — Session store: passphrase unlock, MEMORY-ONLY keys, auto-lock.
//
// Responsibilities (spec H3 / M5):
//   * First login (account has no identity): show an 8-word passphrase with a
//     MANDATORY "save this — there is no recovery" acknowledgement, then generate
//     the identity, wrap the private keys, and publish them (`identity/init`).
//   * Returning login (wrapped keys exist server-side): the caller supplies the
//     already-obtained wrapped blob; unwrap with the passphrase and hold the
//     resulting Identity IN MEMORY. The store stays decoupled from the network and
//     does not self-fetch the blob; the caller obtains it from the PRE-AUTH
//     bootstrap route (GET /identity/bootstrap — server resolves the user by tailnet
//     IP and returns only that user's own passphrase-encrypted blob), which is what
//     resolves the old chicken-and-egg (the signing key that answers the challenge
//     lives inside the blob, so the authed wrapped read cannot serve a first return).
//   * The unwrapped private keys live ONLY in this object's private fields (closure
//     state). They are NEVER written to localStorage/sessionStorage/IndexedDB/
//     cookies. lock() / the inactivity auto-lock drop the in-memory reference and
//     return to a locked state.
//
// SECURITY:
//   * No secret ever touches web storage — this module makes ZERO storage calls.
//   * Wrong passphrase fails closed: `unwrapPrivateKeys` throws on the secretbox
//     auth failure, we surface the throw, and the store stays locked with no
//     identity.
//   * The auto-lock timer is fully injectable so the auto-lock is deterministic in
//     tests (no real wall clock).
import {
  defaultKdf,
  generatePassphrase as defaultGeneratePassphrase,
  unwrapPrivateKeys,
  wrapPrivateKeys,
} from "../crypto/passphrase";
import { generateIdentity, toPublicBundle } from "../crypto/identity";
import type { Identity, PublicBundle, WrappedKeys } from "../crypto/types";

/** Default inactivity window before the store auto-locks (spec H3): 15 minutes. */
export const DEFAULT_IDLE_MS = 15 * 60 * 1000;

/**
 * The slice of the network layer (the Task 3.1 ApiClient) the session store
 * depends on. Kept as a narrow interface so the store is unit-testable without a
 * live server and so it never reaches past these two operations.
 *
 * Both are modelled on ONE identity-bound backend: in production the store builds
 * an ApiClient ONLY once it holds the unlocked Identity, and that one client both
 * runs the Ed25519 auth handshake (it owns the signing key) and serves the REST
 * routes.
 *
 * The store does NOT fetch the wrapped private-keys blob itself — a deliberate
 * decoupling that keeps the store network-free and unit-testable. The caller obtains
 * the blob from the PRE-AUTH bootstrap route (GET /identity/bootstrap) and hands it
 * to `unlock()`. (The authed `GET /identity/me/wrapped` cannot serve the FIRST
 * returning login: authenticating needs `signSec`, which only exists AFTER unwrapping
 * the very blob you would be fetching — so the pre-auth bootstrap, gated by the
 * tailnet source IP, is what breaks that chicken-and-egg.)
 */
export interface SessionBackend {
  /** Run the auth handshake (signs the challenge with the unlocked signSec). */
  authenticate(): Promise<void>;
  /** POST /identity/init — publish the public bundle + wrapped private keys (once). */
  identityInit(bundle: PublicBundle, wrapped: WrappedKeys): Promise<void>;
}

export interface SessionStoreOptions {
  /**
   * Build the identity-bound backend. In production it constructs an
   * ApiClient(baseUrl, identity). It is ALWAYS called with the unlocked Identity
   * (never null/locked): the store builds the backend only after it holds the key,
   * so the backend can run the Ed25519 handshake with that key. Injectable for tests.
   */
  backendFactory: (identity: Identity) => SessionBackend;
  /** Injectable clock (defaults to Date.now). */
  now?: () => number;
  /** Injectable timer (defaults to setTimeout) — returns an opaque handle. */
  setTimer?: (cb: () => void, delayMs: number) => number;
  /** Injectable timer cancel (defaults to clearTimeout). */
  clearTimer?: (handle: number) => void;
  /** Inactivity window before auto-lock (default 15 min). */
  idleMs?: number;
  /** Injectable passphrase generator (defaults to the audited 8-word diceware). */
  generatePassphrase?: () => string;
  /**
   * Notified when the INACTIVITY TIMER auto-locks the store (spec H3/M5 — F-CRIT). The
   * UI subscribes to run the single hard-lock path (backend teardown + UI relock +
   * object-URL revocation) IMMEDIATELY on timer fire, instead of waiting for a later
   * visibility/pagehide event. NOT called by an explicit `lock()` (that path is driven
   * by the UI's hardLock, which already does the full teardown) — only the timer.
   */
  onAutoLock?: () => void;
}

/** Thrown when a caller needs the identity but the store is locked. */
export class LockedError extends Error {
  constructor() {
    super("session is locked — unlock with the passphrase first");
    this.name = "LockedError";
  }
}

/**
 * The handle returned by `beginFirstLogin`. The UI shows `passphrase` with a
 * required "I have saved it — there is no recovery" acknowledgement, and ONLY
 * after the user confirms does `confirmSaved()` actually generate + publish the
 * identity and unlock the session. If the user never confirms, no identity is
 * created and the store stays locked.
 */
export interface FirstLoginHandle {
  /** The 8-word passphrase the user MUST save (no recovery). Shown once. */
  readonly passphrase: string;
  /** The mandatory save-acknowledgement: creates + publishes the identity, unlocks. */
  confirmSaved(): Promise<Identity>;
}

export class SessionStore {
  private readonly backendFactory: (identity: Identity) => SessionBackend;
  private readonly setTimer: (cb: () => void, delayMs: number) => number;
  private readonly clearTimer: (handle: number) => void;
  private readonly idleMs: number;
  private readonly genPassphrase: () => string;
  /**
   * Notified when the inactivity timer auto-locks. Mutable so the UI can register its
   * hard-lock handler after construction (the store is built before the UI mounts).
   */
  private onAutoLock: (() => void) | null;

  /** MEMORY-ONLY: the unwrapped identity. null === locked. Never persisted. */
  private identity: Identity | null = null;
  /** The authenticated backend for the unlocked identity (memory-only). */
  private backend: SessionBackend | null = null;
  /** Handle for the inactivity auto-lock timer. */
  private idleTimer: number | null = null;

  constructor(opts: SessionStoreOptions) {
    this.backendFactory = opts.backendFactory;
    this.setTimer =
      opts.setTimer ??
      ((cb, delay) => setTimeout(cb, delay) as unknown as number);
    this.clearTimer =
      opts.clearTimer ?? ((h) => clearTimeout(h as unknown as ReturnType<typeof setTimeout>));
    this.idleMs = opts.idleMs ?? DEFAULT_IDLE_MS;
    this.genPassphrase = opts.generatePassphrase ?? (() => defaultGeneratePassphrase(8));
    this.onAutoLock = opts.onAutoLock ?? null;
  }

  /** True while no identity is held in memory (the default + post-lock state). */
  isLocked(): boolean {
    return this.identity === null;
  }

  /**
   * The in-memory identity, or throw if locked. Callers (message send, key
   * pinning, etc.) MUST go through this so a locked store can never leak a stale
   * reference. The returned object is the live in-memory identity — do not persist.
   */
  requireIdentity(): Identity {
    if (this.identity === null) throw new LockedError();
    return this.identity;
  }

  /** The authenticated backend for the unlocked session, or throw if locked. */
  requireBackend(): SessionBackend {
    if (this.backend === null) throw new LockedError();
    return this.backend;
  }

  /**
   * Returning login: unwrap the (already-obtained) wrapped private keys with the
   * passphrase and hold the Identity in memory. Fails CLOSED — a wrong passphrase
   * makes `unwrapPrivateKeys` throw (secretbox auth failure) and the store stays
   * locked with NO identity and NO backend retained.
   *
   * `wrapped` is REQUIRED: the store stays network-free and does not fetch it. The
   * caller obtains it from the PRE-AUTH bootstrap route (GET /identity/bootstrap),
   * which resolves the user by tailnet IP and returns only that user's own blob —
   * the path that breaks the old chicken-and-egg (the authed wrapped read needs the
   * signing key that lives INSIDE this very blob).
   *
   * Flow: `unwrapPrivateKeys` (the fail-closed point) → verify the unwrapped
   * userId matches the login → build the identity-bound backend with the unlocked
   * key → authenticate with that key → adopt. We touch NO field until a successful
   * unwrap+auth, so a wrong passphrase (or a wrong-account blob) never leaves a
   * half-unlocked state.
   */
  async unlock(userId: string, passphrase: string, wrapped: WrappedKeys): Promise<Identity> {
    // unwrapPrivateKeys throws on a wrong passphrase (secretbox auth failure) —
    // this is the fail-closed point. Nothing below runs on a bad passphrase, and
    // because we have not touched any field yet the store stays locked on throw.
    const identity = unwrapPrivateKeys(wrapped, passphrase);
    if (identity.userId !== userId) {
      throw new Error("unlock: unwrapped identity userId does not match login");
    }
    const backend = this.backendFactory(identity);
    await backend.authenticate();
    this.adopt(identity, backend);
    return identity;
  }

  /**
   * Resume an already-unwrapped Identity into the live session (the device-bound
   * quick-unlock paths: an auto-resumed active session, or a custom-password unlock).
   *
   * The Identity here was produced by the device-unlock layer (store/device_unlock.ts):
   * decrypted under the NON-EXTRACTABLE device key (+ the custom password for the
   * password path). It is the SAME shape as a passphrase unwrap, so we run the IDENTICAL
   * post-unlock steps — build the identity-bound backend with the unlocked key,
   * authenticate (Ed25519 handshake) with that key, adopt + arm the idle timer. We touch
   * NO field until authenticate() succeeds, so a transport failure leaves the store
   * locked (fail closed), exactly like unlock(). This is strictly additive: it never
   * touches the passphrase and the passphrase remains the master/recovery secret.
   *
   * `userId` is verified against the resumed identity (defence in depth — the device
   * records are this device's own, but a mismatch must never adopt the wrong account).
   */
  async resumeIdentity(userId: string, identity: Identity): Promise<Identity> {
    if (identity.userId !== userId) {
      throw new Error("resumeIdentity: identity userId does not match login");
    }
    const backend = this.backendFactory(identity);
    await backend.authenticate();
    this.adopt(identity, backend);
    return identity;
  }

  /**
   * First login: generate the passphrase to show the user. Returns a handle whose
   * `confirmSaved()` (the mandatory save-acknowledgement) actually creates the
   * identity, wraps it, publishes it, and unlocks. Nothing is generated/published
   * until the user confirms, so an abandoned first-login leaves no trace.
   */
  async beginFirstLogin(userId: string): Promise<FirstLoginHandle> {
    const passphrase = this.genPassphrase();
    const self = this;
    let consumed = false;
    return {
      passphrase,
      async confirmSaved(): Promise<Identity> {
        if (consumed) throw new Error("confirmSaved already called");
        consumed = true;
        const identity = generateIdentity(userId);
        const wrapped = wrapPrivateKeys(identity, passphrase, defaultKdf());
        const bundle = toPublicBundle(identity);
        const backend = self.backendFactory(identity);
        await backend.authenticate();
        await backend.identityInit(bundle, wrapped);
        self.adopt(identity, backend);
        return identity;
      },
    };
  }

  /**
   * Register (or clear, with null) the handler the store calls when the INACTIVITY
   * TIMER auto-locks (F-CRIT). The UI sets this to its single hard-lock path in a
   * lifecycle effect, so a timer fire immediately tears down the backend + UI + image
   * URLs — it no longer waits for a separate visibility/pagehide event. Idempotent.
   */
  setAutoLockHandler(handler: (() => void) | null): void {
    this.onAutoLock = handler;
  }

  /** User activity: reset the inactivity auto-lock timer (no-op while locked). */
  touch(): void {
    if (this.identity === null) return;
    this.armIdleTimer();
  }

  /** Lock now: drop the in-memory keys + backend and cancel the auto-lock timer. */
  lock(): void {
    this.identity = null;
    this.backend = null;
    if (this.idleTimer !== null) {
      this.clearTimer(this.idleTimer);
      this.idleTimer = null;
    }
  }

  // ----- internals -----------------------------------------------------------

  /** Adopt a freshly-unlocked identity+backend and arm the inactivity timer. */
  private adopt(identity: Identity, backend: SessionBackend): void {
    this.identity = identity;
    this.backend = backend;
    this.armIdleTimer();
  }

  /** (Re)start the inactivity auto-lock countdown. */
  private armIdleTimer(): void {
    if (this.idleTimer !== null) {
      this.clearTimer(this.idleTimer);
      this.idleTimer = null;
    }
    this.idleTimer = this.setTimer(() => {
      this.idleTimer = null;
      this.lock();
      // Notify the UI so the SINGLE hard-lock path runs immediately on timer fire
      // (backend teardown + UI relock + object-URL revocation) — F-CRIT. We do this
      // only for the timer; an explicit lock() is already driven by the UI's hardLock.
      this.onAutoLock?.();
    }, this.idleMs);
  }
}
