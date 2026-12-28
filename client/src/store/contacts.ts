// src/store/contacts.ts
//
// Task 3.3 — Contacts + safety numbers + key-change warnings (spec C3, H4).
//
// Responsibilities:
//   * Fetch GET /contacts and PIN each contact's PublicBundle on first verification.
//   * Expose safetyNumber(me, contact) — the out-of-band fingerprint the owner
//     compares on a call / in person to defeat a server key-swap (spec C3).
//   * Trust-on-first-use with a HARD block on change: if a later-fetched bundle's
//     keyId differs from the pinned one, BLOCK messaging to that contact and raise
//     a loud "identity changed — re-verify" state. The new key is NOT trusted (the
//     OLD pinned bundle is kept) until the owner explicitly re-confirms out of band
//     via confirmReverify(contactId), which re-pins to the new key.
//
// SECURITY (spec M5):
//   * This module makes ZERO web-storage calls — pinned state is MEMORY-ONLY. Even
//     though it only ever holds PUBLIC bundles (no secrets), keeping it in memory
//     for v1 avoids any persistence-of-trust-state surprises. The unwrapped private
//     keys and plaintext never come near this module.
//   * No DOM / rendering happens here (textContent-only rendering is the UI layer's
//     job, Task 3.6); this is pure logic + state.
//
// FAILS CLOSED:
//   * A key change blocks until an EXPLICIT human confirmReverify — never an
//     automatic re-pin. A still-pending change on a later refresh stays blocked and
//     does not silently adopt the new key.
import { safetyNumber as cryptoSafetyNumber } from "../crypto/safety";
import { computeKeyId } from "../crypto/identity";
import { b64decode } from "../crypto/b64";
import type { PublicBundle } from "../crypto/types";

/**
 * The keyId a bundle ACTUALLY has, derived locally from its real signPub/boxPub —
 * never the server-supplied `bundle.keyId` field. The relay is untrusted (spec C3):
 * a compromised server could return a bundle whose `keyId` field equals the pinned
 * value but whose keys are ATTACKER keys, or whose `keyId` field lies about its own
 * keys. We pin and compare on THIS derived id so a key swap is always detected,
 * independent of whatever the server claims in `bundle.keyId`.
 *
 * Returns null only if the keys themselves are unparseable (malformed base64).
 */
function deriveKeyId(bundle: PublicBundle): string | null {
  try {
    return computeKeyId(b64decode(bundle.signPub), b64decode(bundle.boxPub));
  } catch {
    return null; // unparseable keys -> nothing to trust
  }
}

/**
 * Return a copy of `bundle` whose `keyId` field is the LOCALLY-derived id (finding
 * F-HIGH-2 / spec C3). The relay is untrusted: a recorded/pinned/exposed bundle must
 * NEVER carry a server-supplied keyId, because `decryptMessage` trusts
 * `senderPinned.keyId` and the messages store derives recipient keyIds from pinned
 * bundles. Normalizing here keeps the locally-derived id authoritative everywhere the
 * store hands a bundle out, so `get()` can never return a server-controlled keyId.
 * Callers pass the already-computed derivedKeyId so this never recomputes.
 */
function normalizeBundle(bundle: PublicBundle, derivedKeyId: string): PublicBundle {
  return { ...bundle, keyId: derivedKeyId };
}

/** The shape of one /contacts entry the server returns. */
export interface ContactsResponse {
  contacts: PublicBundle[];
}

/**
 * The slice of the network layer (the Task 3.1 ApiClient) this store depends on.
 * Narrowed to one operation so the store is unit-testable without a live server
 * and never reaches past it. In production this is satisfied by `ApiClient`.
 */
export interface ContactsBackend {
  /** GET /contacts — the peers this account may message. */
  contacts(): Promise<ContactsResponse>;
}

/**
 * A detected, UNRESOLVED key change for a pinned contact. Its presence means the
 * contact is blocked until confirmReverify re-pins. Carries both ids so the UI can
 * show the owner exactly what changed (rendered with textContent only — see H4).
 */
export interface KeyChange {
  contactId: string;
  /** The LOCALLY-DERIVED keyId of the key we currently trust (still pinned). */
  pinnedKeyId: string;
  /**
   * The LOCALLY-DERIVED keyId of the key the server most recently returned (computed
   * from its real signPub/boxPub, NOT the server's keyId field — and NOT trusted yet).
   */
  newKeyId: string;
  /** The unverified new bundle, kept so confirmReverify can re-pin to it. */
  newBundle: PublicBundle;
}

/** Internal per-contact pin record (memory-only, public data only). */
interface PinnedContact {
  /** The trusted, pinned PublicBundle. */
  bundle: PublicBundle;
  /**
   * The keyId DERIVED locally from `bundle`'s signPub/boxPub (the value we trust and
   * compare against — never the server-supplied field). Equals `bundle.keyId` for a
   * self-consistent honest bundle.
   */
  derivedKeyId: string;
  /** A detected-but-unresolved key change, or null when none is pending. */
  pendingChange: KeyChange | null;
  /**
   * The MOST RECENT self-consistent bundle the server returned for this contact,
   * with its locally-derived id. Distinct from `bundle` (the trusted pin): when a
   * key change is pending this is whatever the server is CURRENTLY presenting (the
   * new key, or — if the server reverted — the old key again). confirmReverify uses
   * it to refuse adopting a key the server no longer presents (finding 2).
   */
  lastSeen: { bundle: PublicBundle; derivedKeyId: string };
  /**
   * EVERY bundle this contact has ever been TRUSTED under, keyed by its locally-derived
   * keyId — the key-epoch history (spec C3). On first pin it holds the one current key;
   * each confirmReverify ADDS the newly-adopted key WITHOUT dropping the old ones. This
   * keeps old messages (signed by a now-rotated key) verifiable under the key that
   * actually signed them, while `bundle` (above) is the CURRENT key used for new sends.
   * Only keys that passed the same trust bar as `bundle` (TOFU pin or an explicit
   * confirmReverify) are ever added — a never-trusted key is never resolvable here, so
   * the lookup fails closed.
   */
  history: Map<string, PublicBundle>;
}

export class ContactsStore {
  private readonly me: PublicBundle;
  private readonly backend: ContactsBackend;
  /** MEMORY-ONLY pinned contacts, keyed by userId. Never persisted. */
  private readonly pinned = new Map<string, PinnedContact>();
  /**
   * userIds whose latest server bundle was REFUSED because it was malformed or
   * self-inconsistent (its self-stated keyId did not match its own keys). We never
   * pin such a bundle; we surface it loudly so the UI can warn instead of silently
   * dropping the peer. Cleared once a trustworthy bundle for that user arrives.
   */
  private readonly rejectedIds = new Set<string>();

  /**
   * @param me      this account's own PublicBundle (one half of every safety number).
   * @param backend the /contacts source (an ApiClient in production).
   */
  constructor(me: PublicBundle, backend: ContactsBackend) {
    this.me = me;
    this.backend = backend;
  }

  /**
   * Fetch the contact roster and reconcile it against the pins. ALL key-change
   * detection compares the LOCALLY-DERIVED keyId (deriveKeyId), never the server's
   * `bundle.keyId` field — the relay is untrusted (spec C3). So a swapped bundle
   * whose `keyId` field is forged to match the pin but whose keys are attacker keys
   * still derives a DIFFERENT id and is caught:
   *   * keys that don't parse                       -> REFUSED (rejected()), pin kept.
   *   * a NEW contact, self-CONSISTENT bundle       -> pin it (trust on first use).
   *   * a NEW contact, self-INCONSISTENT bundle
   *     (field != derived)                          -> REFUSED, not pinned.
   *   * a known contact, SAME derived keyId,
   *     self-CONSISTENT                             -> no-op (re-confirms the pin).
   *   * a known contact, SAME derived keyId but
   *     self-INCONSISTENT field                     -> REFUSED (malformed), pin kept.
   *   * a known contact, DIFFERENT derived keyId    -> record a pending KeyChange and
   *                                                   BLOCK (keep the OLD pin; do NOT
   *                                                   adopt the new key) — regardless
   *                                                   of what the keyId field claims.
   *   * a known contact with a change ALREADY
   *     pending                                     -> stay blocked; keep the old pin
   *                                                   (refresh the recorded new bundle
   *                                                   so a re-verify pins the latest).
   * Contacts the server stops returning are left pinned (we never silently forget a
   * trusted identity).
   */
  async refresh(): Promise<void> {
    const { contacts } = await this.backend.contacts();
    for (const bundle of contacts) {
      const derivedKeyId = deriveKeyId(bundle);
      if (derivedKeyId === null) {
        // Unparseable keys — refuse; never overwrite an existing good pin.
        this.rejectedIds.add(bundle.userId);
        continue;
      }

      const existing = this.pinned.get(bundle.userId);

      // Normalize EVERY bundle we record/pin/expose so its keyId is the locally-derived
      // id, never the server-controlled field (finding F-HIGH-2 / spec C3).
      const normalized = normalizeBundle(bundle, derivedKeyId);

      if (existing !== undefined && derivedKeyId !== existing.derivedKeyId) {
        // The KEYS changed (by locally-derived id). This is the swap/rotation case —
        // BLOCK regardless of the (untrusted) keyId field. Keep the OLD pin; record
        // the pending change with derived ids so the warning is honest.
        this.rejectedIds.delete(bundle.userId);
        existing.pendingChange = {
          contactId: bundle.userId,
          pinnedKeyId: existing.derivedKeyId,
          newKeyId: derivedKeyId,
          newBundle: normalized,
        };
        // Record what the server is CURRENTLY presenting so confirmReverify can
        // refuse adopting a key the server later stops serving (finding 2).
        existing.lastSeen = { bundle: normalized, derivedKeyId };
        continue;
      }

      // From here the keys are NEW (no existing pin) or UNCHANGED vs the pin. In both
      // cases we additionally require the bundle to be self-consistent before we pin
      // or re-confirm it: an honest server never sends a keyId field that disagrees
      // with its own keys, so a mismatch is malformed/tampered and is refused.
      if (bundle.keyId !== derivedKeyId) {
        this.rejectedIds.add(bundle.userId); // keep any existing good pin untouched
        continue;
      }
      this.rejectedIds.delete(bundle.userId);

      if (existing === undefined) {
        // Trust on first use: pin the self-consistent bundle, nothing pending. Store the
        // NORMALIZED bundle so the pinned keyId is always the locally-derived id.
        this.pinned.set(bundle.userId, {
          bundle: normalized,
          derivedKeyId,
          pendingChange: null,
          lastSeen: { bundle: normalized, derivedKeyId },
          // Seed the key-epoch history with the first trusted key.
          history: new Map([[derivedKeyId, normalized]]),
        });
        continue;
      }
      // Same trusted key (by derived id), self-consistent — re-confirms the pin. We
      // deliberately do NOT clear a pending change here: a pending change is only
      // resolved by an explicit confirmReverify, and by construction its pinned
      // bundle is the OLD key, so this branch means the server reverted to it. Record
      // that the server is once again presenting the OLD key so confirmReverify will
      // refuse to adopt the now-stale pending new key (finding 2).
      existing.lastSeen = { bundle: normalized, derivedKeyId };
    }
  }

  /**
   * True when the contact's latest server bundle was REFUSED as malformed or
   * self-inconsistent (forged/garbled keyId field). The UI should surface this
   * loudly; it never means a key was silently adopted.
   */
  rejected(contactId: string): boolean {
    return this.rejectedIds.has(contactId);
  }

  /** The pinned contacts (the TRUSTED bundles), as a fresh array. */
  list(): PublicBundle[] {
    return [...this.pinned.values()].map((p) => p.bundle);
  }

  /** The pinned (trusted) bundle for a contact, or undefined if unknown. */
  get(contactId: string): PublicBundle | undefined {
    return this.pinned.get(contactId)?.bundle;
  }

  /**
   * True when messaging this contact must be BLOCKED: a key change was detected and
   * has not been re-verified by the owner. False for an unknown contact (there is
   * nothing pinned to be in conflict with).
   */
  isBlocked(contactId: string): boolean {
    return this.pinned.get(contactId)?.pendingChange != null;
  }

  /** The unresolved key change for a contact, or null when none is pending. */
  keyChange(contactId: string): KeyChange | null {
    return this.pinned.get(contactId)?.pendingChange ?? null;
  }

  /** The userIds of every contact currently blocked on an unresolved key change. */
  blockedContacts(): string[] {
    const out: string[] = [];
    for (const [userId, p] of this.pinned) {
      if (p.pendingChange != null) out.push(userId);
    }
    return out;
  }

  /**
   * The out-of-band safety number for the TRUSTED (pinned) bundle of a contact.
   * Order-independent (delegates to the audited crypto helper). Throws for an
   * unknown contact — there is no key to fingerprint.
   *
   * NOTE: while a contact is blocked this is the safety number of the OLD pinned
   * key (the new key is not trusted). The UI compares this number out of band and
   * only then calls confirmReverify.
   */
  safetyNumber(contactId: string): string {
    const bundle = this.get(contactId);
    if (bundle === undefined) {
      throw new Error(`safetyNumber: unknown contact "${contactId}"`);
    }
    return cryptoSafetyNumber(this.me, bundle);
  }

  /**
   * The out-of-band safety number for the PENDING NEW key of a blocked contact —
   * the number the owner must compare on a call / in person BEFORE calling
   * confirmReverify. Computed over the new bundle, so it differs from safetyNumber()
   * (which is the still-trusted OLD key). Throws if there is no pending change
   * (nothing to verify) or the contact is unknown.
   *
   * This is the verification step that gives the key-change flow its security value
   * (spec C3): without it confirmReverify would be a blind "trust the new key".
   */
  pendingSafetyNumber(contactId: string): string {
    const existing = this.pinned.get(contactId);
    if (existing === undefined) {
      throw new Error(`pendingSafetyNumber: unknown contact "${contactId}"`);
    }
    if (existing.pendingChange === null) {
      throw new Error(`pendingSafetyNumber: no pending key change for "${contactId}"`);
    }
    return cryptoSafetyNumber(this.me, existing.pendingChange.newBundle);
  }

  /**
   * The owner has re-verified the contact OUT OF BAND and accepts the new key:
   * re-pin to the CURRENTLY-SERVED key and clear the block. A no-op (not an error)
   * when there is no pending change, so the UI can call it idempotently. Unknown
   * contact => no-op.
   *
   * Finding 2 — never adopt a key the server no longer presents: confirmReverify
   * re-pins only when the key the server is CURRENTLY serving (lastSeen) is still the
   * pending new key. If the server has since reverted to the old key (or moved to yet
   * another key), the recorded new key is stale/suspicious — we REFUSE to adopt it and
   * stay blocked, forcing a fresh refresh so the owner re-examines the live key. This
   * means an owner who confirms because "it looks normal again" can never silently
   * pin the very key that raised the warning.
   *
   * This is the ONLY path that adopts a changed key — there is no automatic re-pin.
   */
  confirmReverify(contactId: string): void {
    const existing = this.pinned.get(contactId);
    if (existing === undefined || existing.pendingChange === null) return;
    // Only adopt the key the server is presenting RIGHT NOW, and only if it is still
    // the verified pending new key. Otherwise refuse and stay blocked.
    if (existing.lastSeen.derivedKeyId !== existing.pendingChange.newKeyId) return;
    existing.bundle = existing.lastSeen.bundle;
    existing.derivedKeyId = existing.lastSeen.derivedKeyId;
    existing.pendingChange = null;
    // Retain the newly-adopted key in the epoch history WITHOUT dropping the prior keys,
    // so messages signed under an OLD key stay verifiable (key epochs / spec C3). The
    // old keys remain resolvable via bundleForKeyId(); `bundle`/`get()` is the new one.
    existing.history.set(existing.derivedKeyId, existing.bundle);
  }

  /**
   * Resolve a contact's TRUSTED bundle by a specific locally-derived keyId — the
   * key-epoch lookup (spec C3). Returns the (normalized) bundle whose derived keyId
   * matches, across the contact's whole trusted history (current + every previously
   * confirmed key), or undefined if no trusted key with that id exists. Used to
   * authenticate a message under the key that ACTUALLY signed it (a message signed by
   * a rotated-away key still verifies under that old key), while `get()` returns the
   * CURRENT bundle for new sends.
   *
   * FAILS CLOSED: a keyId that was never pinned/confirmed (e.g. a forged sender key, or
   * the still-untrusted PENDING key of a blocked contact) is NOT in `history`, so this
   * returns undefined and the caller rejects the message.
   */
  bundleForKeyId(contactId: string, keyId: string): PublicBundle | undefined {
    return this.pinned.get(contactId)?.history.get(keyId);
  }
}
