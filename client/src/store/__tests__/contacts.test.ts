// src/store/__tests__/contacts.test.ts
//
// Task 3.3 — contacts store: fetch /contacts, pin each PublicBundle on first
// verification, expose safetyNumber(me, contact), and BLOCK messaging on a
// pinned-keyId change (loud "identity changed — re-verify") until the owner
// explicitly re-pins via confirmReverify(contactId).
//
// The store is driven through an injectable backend (the slice of the 3.1
// ApiClient it needs) so no live server is required. The crypto (safetyNumber /
// computeKeyId) is the REAL audited Phase 1 core — only the transport is faked.
import { describe, it, expect, beforeAll, beforeEach } from "vitest";
import { ready } from "../../crypto/sodium";
import { generateIdentity, toPublicBundle, computeKeyId } from "../../crypto/identity";
import { safetyNumber } from "../../crypto/safety";
import { b64decode } from "../../crypto/b64";
import type { Identity, PublicBundle } from "../../crypto/types";
import { ContactsStore, type ContactsBackend } from "../contacts";

beforeAll(async () => {
  await ready();
});

let me: Identity;
let myBundle: PublicBundle;

beforeEach(() => {
  me = generateIdentity("alice");
  myBundle = toPublicBundle(me);
});

/** A fake backend whose returned contact list the test controls per-call. */
function makeBackend(initial: PublicBundle[]): ContactsBackend & {
  set(contacts: PublicBundle[]): void;
  calls(): number;
} {
  let current = initial;
  let calls = 0;
  return {
    async contacts() {
      calls++;
      return { contacts: current };
    },
    set(contacts: PublicBundle[]) {
      current = contacts;
    },
    calls: () => calls,
  };
}

describe("ContactsStore — fetch + pin", () => {
  it("fetches /contacts and pins each bundle on first refresh", async () => {
    const bob = toPublicBundle(generateIdentity("bob"));
    const carol = toPublicBundle(generateIdentity("carol"));
    const store = new ContactsStore(myBundle, makeBackend([bob, carol]));

    await store.refresh();

    const list = store.list();
    expect(list.map((c) => c.userId).sort()).toEqual(["bob", "carol"]);
    expect(store.get("bob")?.keyId).toBe(bob.keyId);
    expect(store.isBlocked("bob")).toBe(false);
    expect(store.isBlocked("carol")).toBe(false);
  });

  it("computes a stable, order-independent safety number for a pinned contact", async () => {
    const bob = toPublicBundle(generateIdentity("bob"));
    const store = new ContactsStore(myBundle, makeBackend([bob]));
    await store.refresh();

    const sn = store.safetyNumber("bob");
    // Matches the raw crypto helper and is order-independent.
    expect(sn).toBe(safetyNumber(myBundle, bob));
    expect(sn).toBe(safetyNumber(bob, myBundle));
    // Stable across repeated refreshes of the SAME key.
    await store.refresh();
    expect(store.safetyNumber("bob")).toBe(sn);
  });

  it("throws for a safety number of an unknown (unpinned) contact", async () => {
    const store = new ContactsStore(myBundle, makeBackend([]));
    await store.refresh();
    expect(() => store.safetyNumber("nobody")).toThrow();
  });
});

describe("ContactsStore — key-change warning (spec C3/H4)", () => {
  it("BLOCKS messaging and raises a warning when a refetched bundle's keyId differs", async () => {
    const bob1 = toPublicBundle(generateIdentity("bob"));
    const backend = makeBackend([bob1]);
    const store = new ContactsStore(myBundle, backend);
    await store.refresh();
    expect(store.isBlocked("bob")).toBe(false);

    // The server now returns a DIFFERENT key for bob (a swap / MITM / rotation).
    const bob2 = toPublicBundle(generateIdentity("bob"));
    expect(bob2.keyId).not.toBe(bob1.keyId);
    backend.set([bob2]);
    await store.refresh();

    expect(store.isBlocked("bob")).toBe(true);
    const w = store.keyChange("bob");
    expect(w).not.toBeNull();
    expect(w!.pinnedKeyId).toBe(bob1.keyId);
    expect(w!.newKeyId).toBe(bob2.keyId);
  });

  it("keeps the OLD pinned bundle (does not silently adopt the new key) while blocked", async () => {
    const bob1 = toPublicBundle(generateIdentity("bob"));
    const backend = makeBackend([bob1]);
    const store = new ContactsStore(myBundle, backend);
    await store.refresh();

    const bob2 = toPublicBundle(generateIdentity("bob"));
    backend.set([bob2]);
    await store.refresh();

    // Still pinned to bob1 — the new key is NOT trusted until re-verified.
    expect(store.get("bob")?.keyId).toBe(bob1.keyId);
    expect(store.safetyNumber("bob")).toBe(safetyNumber(myBundle, bob1));
  });

  it("confirmReverify re-pins to the new key and clears the block", async () => {
    const bob1 = toPublicBundle(generateIdentity("bob"));
    const backend = makeBackend([bob1]);
    const store = new ContactsStore(myBundle, backend);
    await store.refresh();

    const bob2 = toPublicBundle(generateIdentity("bob"));
    backend.set([bob2]);
    await store.refresh();
    expect(store.isBlocked("bob")).toBe(true);

    store.confirmReverify("bob");

    expect(store.isBlocked("bob")).toBe(false);
    expect(store.keyChange("bob")).toBeNull();
    expect(store.get("bob")?.keyId).toBe(bob2.keyId);
    expect(store.safetyNumber("bob")).toBe(safetyNumber(myBundle, bob2));
  });

  it("a refresh that re-confirms the SAME (already pinned) key does not block", async () => {
    const bob = toPublicBundle(generateIdentity("bob"));
    const store = new ContactsStore(myBundle, makeBackend([bob]));
    await store.refresh();
    await store.refresh();
    expect(store.isBlocked("bob")).toBe(false);
    expect(store.keyChange("bob")).toBeNull();
  });

  it("a STILL-pending key change on the next refresh stays blocked (does not re-pin or clear)", async () => {
    const bob1 = toPublicBundle(generateIdentity("bob"));
    const backend = makeBackend([bob1]);
    const store = new ContactsStore(myBundle, backend);
    await store.refresh();

    const bob2 = toPublicBundle(generateIdentity("bob"));
    backend.set([bob2]);
    await store.refresh();
    await store.refresh(); // a second refresh while the change is unresolved

    expect(store.isBlocked("bob")).toBe(true);
    expect(store.get("bob")?.keyId).toBe(bob1.keyId);
  });

  it("confirmReverify on a contact with no pending change is a no-op (does not throw)", async () => {
    const bob = toPublicBundle(generateIdentity("bob"));
    const store = new ContactsStore(myBundle, makeBackend([bob]));
    await store.refresh();
    expect(() => store.confirmReverify("bob")).not.toThrow();
    expect(store.isBlocked("bob")).toBe(false);
  });

  it("isBlocked / keyChange for an unknown contact are false / null (not a throw)", () => {
    const store = new ContactsStore(myBundle, makeBackend([]));
    expect(store.isBlocked("ghost")).toBe(false);
    expect(store.keyChange("ghost")).toBeNull();
  });

  it("blockedContacts() lists exactly the contacts with a pending key change", async () => {
    const bob1 = toPublicBundle(generateIdentity("bob"));
    const carol = toPublicBundle(generateIdentity("carol"));
    const backend = makeBackend([bob1, carol]);
    const store = new ContactsStore(myBundle, backend);
    await store.refresh();
    expect(store.blockedContacts()).toEqual([]);

    const bob2 = toPublicBundle(generateIdentity("bob"));
    backend.set([bob2, carol]);
    await store.refresh();

    expect(store.blockedContacts()).toEqual(["bob"]);
  });
});

describe("ContactsStore — key id is derived locally, not trusted from the server (finding 1 / spec C3)", () => {
  // The relay is UNTRUSTED. A compromised server could return a bundle whose
  // keyId equals the originally-pinned value but whose signPub/boxPub are ATTACKER
  // keys. If detection trusted bundle.keyId verbatim, isBlocked would stay false and
  // messaging would proceed against swapped keys. The store must recompute the
  // canonical keyId from the bundle's actual signPub/boxPub and compare on THAT.

  it("BLOCKS a swapped bundle that forges the pinned keyId but carries different signPub/boxPub", async () => {
    const bob1 = toPublicBundle(generateIdentity("bob"));
    const backend = makeBackend([bob1]);
    const store = new ContactsStore(myBundle, backend);
    await store.refresh();
    expect(store.isBlocked("bob")).toBe(false);

    // Attacker keys, but the server LIES that keyId is still the pinned value.
    const attacker = toPublicBundle(generateIdentity("bob"));
    expect(attacker.keyId).not.toBe(bob1.keyId); // genuinely different identity
    const forged: PublicBundle = {
      userId: "bob",
      boxPub: attacker.boxPub,
      signPub: attacker.signPub,
      keyId: bob1.keyId, // forged to match the pin
    };
    backend.set([forged]);
    await store.refresh();

    // Detected as a change despite the matching keyId field.
    expect(store.isBlocked("bob")).toBe(true);
    // Still pinned to the real first key — the swapped key is NOT trusted.
    expect(store.get("bob")?.signPub).toBe(bob1.signPub);
    expect(store.get("bob")?.boxPub).toBe(bob1.boxPub);
  });

  it("BLOCKS a self-inconsistent bundle whose stated keyId does not match its own signPub/boxPub", async () => {
    const bob1 = toPublicBundle(generateIdentity("bob"));
    const backend = makeBackend([bob1]);
    const store = new ContactsStore(myBundle, backend);
    await store.refresh();

    // Same real keys as the pin, but the server hands back a garbage keyId field.
    const tampered: PublicBundle = {
      userId: "bob",
      boxPub: bob1.boxPub,
      signPub: bob1.signPub,
      keyId: "AAAAAAAAAAA", // does not match computeKeyId(signPub, boxPub)
    };
    // Sanity: the stated keyId really is wrong for these keys.
    const derived = computeKeyId(b64decode(bob1.signPub), b64decode(bob1.boxPub));
    expect(tampered.keyId).not.toBe(derived);

    backend.set([tampered]);
    await store.refresh();

    // The bundle is internally inconsistent -> REFUSED (never trusted/pinned), and
    // surfaced via rejected(). The verified old pin is retained untouched.
    expect(store.rejected("bob")).toBe(true);
    expect(store.get("bob")?.keyId).toBe(bob1.keyId);
  });

  it("REFUSES (does not pin) a bundle whose keys match the pin but whose keyId field is garbled", async () => {
    const bob1 = toPublicBundle(generateIdentity("bob"));
    const backend = makeBackend([bob1]);
    const store = new ContactsStore(myBundle, backend);
    await store.refresh();

    // Genuine same keys; only the (untrusted) keyId field is wrong. A trustworthy
    // honest server never produces a self-inconsistent bundle, so we refuse it
    // rather than silently treating the field as authoritative.
    const sameKeysWrongField: PublicBundle = {
      userId: "bob",
      boxPub: bob1.boxPub,
      signPub: bob1.signPub,
      keyId: "totally-wrong",
    };
    backend.set([sameKeysWrongField]);
    await store.refresh();

    // Not a key-CHANGE (the keys are unchanged), but still refused as malformed.
    expect(store.rejected("bob")).toBe(true);
    expect(store.isBlocked("bob")).toBe(false);
    // The good pin is kept intact.
    expect(store.get("bob")?.keyId).toBe(bob1.keyId);
  });

  it("a contact with a self-consistent first bundle pins on the LOCALLY-derived id", async () => {
    const bob = toPublicBundle(generateIdentity("bob"));
    const store = new ContactsStore(myBundle, makeBackend([bob]));
    await store.refresh();
    // The pinned record reflects the derived id (which equals toPublicBundle's id).
    const derived = computeKeyId(b64decode(bob.signPub), b64decode(bob.boxPub));
    expect(store.get("bob")?.keyId).toBe(derived);
    expect(store.isBlocked("bob")).toBe(false);
  });

  it("rejects an internally-inconsistent FIRST bundle (TOFU still verifies self-consistency)", async () => {
    // Even on first use we must not pin a bundle whose stated keyId lies about its
    // keys — TOFU trusts the keys, but a self-inconsistent bundle is malformed.
    const real = toPublicBundle(generateIdentity("bob"));
    const badFirst: PublicBundle = {
      userId: "bob",
      boxPub: real.boxPub,
      signPub: real.signPub,
      keyId: "mismatched-id",
    };
    const store = new ContactsStore(myBundle, makeBackend([badFirst]));
    await store.refresh();

    // Nothing trustworthy was pinned.
    expect(store.get("bob")).toBeUndefined();
    // And the contact is flagged so the UI surfaces it loudly rather than silently
    // dropping a peer.
    expect(store.rejected("bob")).toBe(true);
  });
});

describe("ContactsStore — verify the NEW key before adopting it (finding 1, spec C3)", () => {
  // The whole security value of the key-change flow is the owner comparing the NEW
  // key's safety number out of band BEFORE re-pinning. The store must expose that
  // number (computed over the pending newBundle), distinct from the OLD pinned one.
  it("pendingSafetyNumber is computed over the NEW bundle and differs from the old", async () => {
    const bob1 = toPublicBundle(generateIdentity("bob"));
    const backend = makeBackend([bob1]);
    const store = new ContactsStore(myBundle, backend);
    await store.refresh();

    const bob2 = toPublicBundle(generateIdentity("bob"));
    backend.set([bob2]);
    await store.refresh();
    expect(store.isBlocked("bob")).toBe(true);

    // The pending number is the NEW key's fingerprint — the one the owner must
    // confirm out of band — NOT the old pinned key's number.
    const pending = store.pendingSafetyNumber("bob");
    expect(pending).toBe(safetyNumber(myBundle, bob2));
    expect(pending).toBe(safetyNumber(bob2, myBundle)); // order-independent
    // It is genuinely different from the still-pinned OLD key's number.
    expect(pending).not.toBe(store.safetyNumber("bob"));
    expect(store.safetyNumber("bob")).toBe(safetyNumber(myBundle, bob1));
  });

  it("pendingSafetyNumber throws when there is no pending change (nothing to verify)", async () => {
    const bob = toPublicBundle(generateIdentity("bob"));
    const store = new ContactsStore(myBundle, makeBackend([bob]));
    await store.refresh();
    expect(() => store.pendingSafetyNumber("bob")).toThrow();
  });

  it("pendingSafetyNumber throws for an unknown contact", async () => {
    const store = new ContactsStore(myBundle, makeBackend([]));
    await store.refresh();
    expect(() => store.pendingSafetyNumber("nobody")).toThrow();
  });
});

describe("ContactsStore — never adopt a key the server no longer presents (finding 2, spec C3)", () => {
  // The documented revert case: pin K1, blocked on K2, the server later re-serves the
  // legitimate K1. The ONLY unblock action must NOT silently re-pin the stale/suspicious
  // K2 — the very key that raised the warning and that the server is no longer serving.
  it("confirmReverify does NOT pin the stale new key after the server reverts to the pinned key", async () => {
    const bob1 = toPublicBundle(generateIdentity("bob"));
    const backend = makeBackend([bob1]);
    const store = new ContactsStore(myBundle, backend);
    await store.refresh();

    // Server swaps to K2 -> blocked on K2.
    const bob2 = toPublicBundle(generateIdentity("bob"));
    backend.set([bob2]);
    await store.refresh();
    expect(store.isBlocked("bob")).toBe(true);
    expect(store.keyChange("bob")!.newKeyId).toBe(bob2.keyId);

    // Server reverts to the legitimate K1 (still blocked — fails closed).
    backend.set([bob1]);
    await store.refresh();
    expect(store.isBlocked("bob")).toBe(true);

    // The owner calls confirmReverify because "it looks normal again". It must NOT
    // silently adopt K2 (the suspicious key the server no longer presents). The pin
    // must never become K2.
    store.confirmReverify("bob");
    expect(store.get("bob")?.keyId).not.toBe(bob2.keyId);
  });

  it("confirmReverify still adopts the new key when the server is genuinely still serving it", async () => {
    const bob1 = toPublicBundle(generateIdentity("bob"));
    const backend = makeBackend([bob1]);
    const store = new ContactsStore(myBundle, backend);
    await store.refresh();

    const bob2 = toPublicBundle(generateIdentity("bob"));
    backend.set([bob2]);
    await store.refresh();
    await store.refresh(); // still serving K2

    store.confirmReverify("bob");
    expect(store.isBlocked("bob")).toBe(false);
    expect(store.keyChange("bob")).toBeNull();
    expect(store.get("bob")?.keyId).toBe(bob2.keyId);
  });
});

describe("ContactsStore — pinned keyId is always the locally-derived id, never the server's (finding F-HIGH-2 / spec C3)", () => {
  // get()/list() must NEVER expose a bundle whose keyId field is server-controlled.
  // decryptMessage trusts senderPinned.keyId, so a server-supplied keyId on a pinned
  // bundle would let the relay influence sender-keyId verification. Every bundle the
  // store records/pins/exposes must carry the LOCALLY-derived keyId.

  it("on first pin, get() returns the locally-derived keyId even if the server's matches its keys", async () => {
    // (self-consistent, so it pins) — assert the exposed keyId is the derived one.
    const bob = toPublicBundle(generateIdentity("bob"));
    const store = new ContactsStore(myBundle, makeBackend([bob]));
    await store.refresh();
    const derived = computeKeyId(b64decode(bob.signPub), b64decode(bob.boxPub));
    expect(store.get("bob")?.keyId).toBe(derived);
  });

  it("after a key change + confirmReverify, the adopted bundle's keyId is LOCALLY derived, never the server value", async () => {
    const bob1 = toPublicBundle(generateIdentity("bob"));
    const backend = makeBackend([bob1]);
    const store = new ContactsStore(myBundle, backend);
    await store.refresh();

    // The new key's REAL keys are X, but the server lies about its keyId field
    // (garbage that does not match X). The change is still detected (derived id of X
    // differs from the pin), so the bundle is recorded as the pending new key.
    const newId = generateIdentity("bob");
    const real = toPublicBundle(newId);
    const derivedNew = computeKeyId(b64decode(real.signPub), b64decode(real.boxPub));
    const serverBundle: PublicBundle = {
      userId: "bob",
      boxPub: real.boxPub,
      signPub: real.signPub,
      keyId: "SERVER-CONTROLLED-GARBAGE", // disagrees with its own keys
    };
    backend.set([serverBundle]);
    await store.refresh();
    expect(store.isBlocked("bob")).toBe(true);

    // The owner verifies the NEW key out of band (pendingSafetyNumber is over the
    // real keys, independent of the lying keyId field) and confirms.
    store.confirmReverify("bob");

    // The adopted pin must carry the LOCALLY-derived id of X, never the server value.
    expect(store.isBlocked("bob")).toBe(false);
    const got = store.get("bob");
    expect(got?.keyId).toBe(derivedNew);
    expect(got?.keyId).not.toBe("SERVER-CONTROLLED-GARBAGE");
  });

  it("the pending KeyChange newBundle carries the locally-derived keyId, not the server's", async () => {
    const bob1 = toPublicBundle(generateIdentity("bob"));
    const backend = makeBackend([bob1]);
    const store = new ContactsStore(myBundle, backend);
    await store.refresh();

    const newId = generateIdentity("bob");
    const real = toPublicBundle(newId);
    const derivedNew = computeKeyId(b64decode(real.signPub), b64decode(real.boxPub));
    const serverBundle: PublicBundle = {
      userId: "bob",
      boxPub: real.boxPub,
      signPub: real.signPub,
      keyId: "lying-server-keyid",
    };
    backend.set([serverBundle]);
    await store.refresh();

    const change = store.keyChange("bob");
    expect(change).not.toBeNull();
    expect(change!.newBundle.keyId).toBe(derivedNew);
    expect(change!.newBundle.keyId).not.toBe("lying-server-keyid");
  });
});

describe("ContactsStore — retain historical bundles by keyId (key epochs / spec C3)", () => {
  // When a contact's key rotates and the owner re-verifies, OLD messages were signed by
  // the OLD key. To keep that history verifiable, the store must retain prior pinned
  // bundles keyed by their locally-derived keyId, so a message signed by an old key can
  // still be authenticated under that old key — while get() returns the CURRENT bundle.
  it("get() returns the current bundle but bundleForKeyId still resolves the retained OLD bundle after reverify", async () => {
    const bob1 = toPublicBundle(generateIdentity("bob"));
    const backend = makeBackend([bob1]);
    const store = new ContactsStore(myBundle, backend);
    await store.refresh();

    // Pre-rotation: the (only) pinned bundle resolves by its keyId.
    expect(store.bundleForKeyId("bob", bob1.keyId)?.signPub).toBe(bob1.signPub);

    // The contact rotates; owner re-verifies + adopts the new key.
    const bob2 = toPublicBundle(generateIdentity("bob"));
    expect(bob2.keyId).not.toBe(bob1.keyId);
    backend.set([bob2]);
    await store.refresh();
    store.confirmReverify("bob");

    // get() now returns the CURRENT (new) bundle (used for new sends).
    expect(store.get("bob")?.keyId).toBe(bob2.keyId);
    // But the OLD bundle is still resolvable by its keyId (so old history verifies).
    const old = store.bundleForKeyId("bob", bob1.keyId);
    expect(old?.signPub).toBe(bob1.signPub);
    expect(old?.boxPub).toBe(bob1.boxPub);
    expect(old?.keyId).toBe(bob1.keyId);
    // The new bundle is resolvable too.
    expect(store.bundleForKeyId("bob", bob2.keyId)?.signPub).toBe(bob2.signPub);
  });

  it("bundleForKeyId returns undefined for a keyId that was never pinned (fail closed)", async () => {
    const bob1 = toPublicBundle(generateIdentity("bob"));
    const store = new ContactsStore(myBundle, makeBackend([bob1]));
    await store.refresh();
    expect(store.bundleForKeyId("bob", "never-pinned-keyid")).toBeUndefined();
    expect(store.bundleForKeyId("ghost", bob1.keyId)).toBeUndefined();
  });

  it("the retained OLD bundle carries the LOCALLY-derived keyId (normalized), never a server value", async () => {
    const bob1 = toPublicBundle(generateIdentity("bob"));
    const backend = makeBackend([bob1]);
    const store = new ContactsStore(myBundle, backend);
    await store.refresh();
    const derived1 = computeKeyId(b64decode(bob1.signPub), b64decode(bob1.boxPub));

    const bob2 = toPublicBundle(generateIdentity("bob"));
    backend.set([bob2]);
    await store.refresh();
    store.confirmReverify("bob");

    const old = store.bundleForKeyId("bob", derived1);
    expect(old).toBeDefined();
    expect(old!.keyId).toBe(derived1);
  });
});

describe("ContactsStore — no secret persistence (spec M5)", () => {
  it("makes no web-storage writes during fetch/pin/key-change", async () => {
    const bob1 = toPublicBundle(generateIdentity("bob"));
    const backend = makeBackend([bob1]);
    const store = new ContactsStore(myBundle, backend);

    await store.refresh();
    const bob2 = toPublicBundle(generateIdentity("bob"));
    backend.set([bob2]);
    await store.refresh();
    store.confirmReverify("bob");

    // The store only ever holds PUBLIC bundles, but assert the stores stay empty
    // regardless — the store must never touch web storage at all.
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });
});
