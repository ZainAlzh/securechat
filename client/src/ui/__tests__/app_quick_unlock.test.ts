// src/ui/__tests__/app_quick_unlock.test.ts
//
// UI integration tests for the device-bound quick-unlock + stay-logged-in feature.
//
// Drives the REAL App + SessionStore + ContactsStore through an in-memory fake
// QuickUnlockFacade (no IndexedDB/WebCrypto needed at the UI layer — the at-rest crypto
// itself is proven in device_unlock.test.ts). Asserts the UI state machine:
//   * after a passphrase unlock, the optional "set a quick password" step appears;
//   * setting it shows the in-app "Forget this device" control;
//   * bootMode "resume" starts unlocked with NO prompt (stay logged in);
//   * bootMode "quick" shows the custom-password screen; the right password unlocks;
//   * a wrong custom password fails closed (stays on the quick screen, calm error);
//   * "Use my passphrase instead" falls back to the passphrase login (recovery);
//   * "Forget this device" wipes the records and drops to the passphrase login;
//   * the idle TIMER invalidates the active session AND lands on the quick screen.
import { describe, it, expect, beforeAll, beforeEach, afterEach, vi } from "vitest";
import { render, fireEvent, cleanup, waitFor } from "@testing-library/preact";
import "@testing-library/jest-dom/vitest";
import { html } from "htm/preact";

import { ready } from "../../crypto/sodium";
import { generateIdentity, toPublicBundle } from "../../crypto/identity";
import { wrapPrivateKeys, defaultKdf } from "../../crypto/passphrase";
import type { Identity, PublicBundle, WrappedKeys } from "../../crypto/types";
import { App, type AppDeps, type ConversationFactory, type QuickUnlockFacade } from "../app";
import { SessionStore } from "../../store/session";
import { ContactsStore } from "../../store/contacts";

beforeAll(async () => {
  await ready();
});

const OWNER = "alice";
const BOB = "bob";
const PASS = "correct horse battery staple etc etc etc";
const QUICK_PW = "device-pw-1"; // 11 chars, has a number + a special char -> satisfies the strong policy
const STRONG_PW = "passw0rd!"; // 9 chars, a number and a special char

let owner: Identity;
let ownerBundle: PublicBundle;
let bobBundle: PublicBundle;
let wrapped: WrappedKeys;

beforeEach(() => {
  owner = generateIdentity(OWNER);
  ownerBundle = toPublicBundle(owner);
  bobBundle = toPublicBundle(generateIdentity(BOB));
  wrapped = wrapPrivateKeys(owner, PASS, defaultKdf());
  localStorage.clear();
  sessionStorage.clear();
});

afterEach(() => cleanup());

/**
 * An in-memory fake of the device-unlock store. It mirrors DeviceUnlockStore's CONTRACT
 * (the layered records, the sliding window, fail-closed) WITHOUT real crypto/IDB — the
 * real at-rest crypto is covered separately. It holds the Identity in a closure (standing
 * in for "sealed under the device key") so resume/unlock return the same object.
 */
function makeFakeDevice(opts: { hasRecord?: boolean; activeId?: Identity | null } = {}) {
  let quickIdentity: Identity | null = opts.hasRecord ? owner : null;
  let quickPw: string | null = opts.hasRecord ? QUICK_PW : null;
  let activeIdentity: Identity | null = opts.activeId ?? null;
  const calls = { bump: 0, invalidate: 0, forget: 0, setup: 0 };
  const facade: QuickUnlockFacade & { calls: typeof calls; peekActive: () => Identity | null } = {
    calls,
    peekActive: () => activeIdentity,
    isSupported: () => true,
    hasQuickUnlock: async () => quickIdentity !== null,
    tryResumeActiveSession: async () => activeIdentity,
    setupQuickUnlock: async (id: Identity, pw: string) => {
      calls.setup++;
      quickIdentity = id;
      quickPw = pw;
      activeIdentity = id; // setup also establishes the active session
    },
    unlockWithPassword: async (pw: string) => {
      if (quickIdentity === null || pw !== quickPw) throw new Error("wrong password");
      activeIdentity = quickIdentity;
      return quickIdentity;
    },
    bumpActiveSession: async () => {
      calls.bump++;
    },
    invalidateActiveSession: async () => {
      calls.invalidate++;
      activeIdentity = null;
    },
    forgetDevice: async () => {
      calls.forget++;
      quickIdentity = null;
      quickPw = null;
      activeIdentity = null;
    },
  };
  return facade;
}

interface Harness {
  deps: AppDeps;
  session: SessionStore;
  device: ReturnType<typeof makeFakeDevice>;
  fireIdle: () => void;
}

function makeHarness(opts: {
  hasIdentity?: boolean;
  bootMode?: AppDeps["bootMode"];
  device?: ReturnType<typeof makeFakeDevice>;
  resumedIdentity?: Identity | null;
}): Harness {
  const api = {
    async contacts() {
      return { contacts: [bobBundle] };
    },
  };
  const contacts = new ContactsStore(ownerBundle, api as never);

  let idleCb: (() => void) | null = null;
  const session = new SessionStore({
    backendFactory: () => ({ authenticate: async () => {}, identityInit: async () => {} }),
    setTimer: (cb) => {
      idleCb = cb;
      return 1;
    },
    clearTimer: () => {
      idleCb = null;
    },
  });

  // If bootMode is "resume", main.ts would have already resumed into the session.
  if (opts.bootMode === "resume" && opts.resumedIdentity) {
    // Mirror main.ts: resume the identity into the session before mount.
    // (resumeIdentity is async; the harness awaits it in the test before render.)
  }

  const conversations: ConversationFactory = {
    convIdFor: () => `${OWNER}|${BOB}`,
    invalidate: () => {},
    open: () => {
      throw new Error("not used in these tests");
    },
  };

  const device = opts.device ?? makeFakeDevice();
  const deps: AppDeps = {
    session,
    userId: OWNER,
    hasIdentity: opts.hasIdentity ?? true,
    fetchWrapped: async () => wrapped,
    contacts,
    refreshContacts: async () => {
      await contacts.refresh();
    },
    conversations,
    blobClient: { uploadBlob: async () => "b", fetchBlob: async () => new Uint8Array() },
    downscale: async (bytes, mime) => ({ full: { bytes, width: 1, height: 1, mime } }),
    presence: {},
    connected: true,
    deviceUnlock: device,
    bootMode: opts.bootMode,
    onUnlocked: () => {},
    onLock: () => {},
  };

  return { deps, session, device, fireIdle: () => idleCb?.() };
}

function renderApp(deps: AppDeps) {
  return render(html`<${App} deps=${deps} />`);
}

describe("App quick-unlock — setup step after passphrase unlock", () => {
  it("offers 'set a quick password' after a passphrase unlock; skipping goes straight in", async () => {
    const h = makeHarness({ bootMode: "passphrase", device: makeFakeDevice({ hasRecord: false }) });
    const { getByLabelText, getByText, getByTestId, queryByTestId } = renderApp(h.deps);

    fireEvent.input(getByLabelText("Passphrase"), { target: { value: PASS } });
    fireEvent.click(getByText("Unlock"));

    // The setup step appears (no record yet on this device).
    await waitFor(() => getByTestId("sc-set-quick"));
    fireEvent.click(getByTestId("sc-skip-quick"));
    // Skipped -> we are in the app (the Lock button is the unlocked marker).
    await waitFor(() => getByText("Lock"));
    expect(queryByTestId("sc-forget-device")).toBeNull(); // no record => no forget control
  });

  it("setting a quick password records it and surfaces the in-app 'Forget this device' control", async () => {
    const device = makeFakeDevice({ hasRecord: false });
    const h = makeHarness({ bootMode: "passphrase", device });
    const { getByLabelText, getByText, getByTestId } = renderApp(h.deps);

    fireEvent.input(getByLabelText("Passphrase"), { target: { value: PASS } });
    fireEvent.click(getByText("Unlock"));
    await waitFor(() => getByTestId("sc-set-quick"));

    fireEvent.input(getByLabelText("Device password"), { target: { value: QUICK_PW } });
    fireEvent.input(getByLabelText("Confirm"), { target: { value: QUICK_PW } });
    fireEvent.click(getByTestId("sc-set-quick"));

    await waitFor(() => getByTestId("sc-forget-device"));
    expect(device.calls.setup).toBe(1);
    expect(device.peekActive()).not.toBeNull(); // active session established
  });

  it("rejects a too-short quick password (button stays disabled, setup not called)", async () => {
    const device = makeFakeDevice({ hasRecord: false });
    const h = makeHarness({ bootMode: "passphrase", device });
    const { getByLabelText, getByText, getByTestId } = renderApp(h.deps);

    fireEvent.input(getByLabelText("Passphrase"), { target: { value: PASS } });
    fireEvent.click(getByText("Unlock"));
    await waitFor(() => getByTestId("sc-set-quick"));

    fireEvent.input(getByLabelText("Device password"), { target: { value: "aB3$x" } });
    fireEvent.input(getByLabelText("Confirm"), { target: { value: "aB3$x" } });
    fireEvent.click(getByTestId("sc-set-quick"));
    expect(device.calls.setup).toBe(0);
    getByText("Use at least 8 characters.");
  });

  it("rejects a quick password with no number", async () => {
    const device = makeFakeDevice({ hasRecord: false });
    const h = makeHarness({ bootMode: "passphrase", device });
    const { getByLabelText, getByText, getByTestId } = renderApp(h.deps);

    fireEvent.input(getByLabelText("Passphrase"), { target: { value: PASS } });
    fireEvent.click(getByText("Unlock"));
    await waitFor(() => getByTestId("sc-set-quick"));

    fireEvent.input(getByLabelText("Device password"), { target: { value: "password!" } });
    fireEvent.input(getByLabelText("Confirm"), { target: { value: "password!" } });
    fireEvent.click(getByTestId("sc-set-quick"));
    expect(device.calls.setup).toBe(0);
    getByText("Include at least one number.");
  });

  it("rejects a quick password with no special character", async () => {
    const device = makeFakeDevice({ hasRecord: false });
    const h = makeHarness({ bootMode: "passphrase", device });
    const { getByLabelText, getByText, getByTestId } = renderApp(h.deps);

    fireEvent.input(getByLabelText("Passphrase"), { target: { value: PASS } });
    fireEvent.click(getByText("Unlock"));
    await waitFor(() => getByTestId("sc-set-quick"));

    fireEvent.input(getByLabelText("Device password"), { target: { value: "password1" } });
    fireEvent.input(getByLabelText("Confirm"), { target: { value: "password1" } });
    fireEvent.click(getByTestId("sc-set-quick"));
    expect(device.calls.setup).toBe(0);
    getByText("Include at least one special character.");
  });

  it("accepts a strong quick password (>=8, number, special)", async () => {
    const device = makeFakeDevice({ hasRecord: false });
    const h = makeHarness({ bootMode: "passphrase", device });
    const { getByLabelText, getByText, getByTestId } = renderApp(h.deps);

    fireEvent.input(getByLabelText("Passphrase"), { target: { value: PASS } });
    fireEvent.click(getByText("Unlock"));
    await waitFor(() => getByTestId("sc-set-quick"));

    fireEvent.input(getByLabelText("Device password"), { target: { value: STRONG_PW } });
    fireEvent.input(getByLabelText("Confirm"), { target: { value: STRONG_PW } });
    fireEvent.click(getByTestId("sc-set-quick"));

    await waitFor(() => getByTestId("sc-forget-device"));
    expect(device.calls.setup).toBe(1);
  });
});

describe("App quick-unlock — boot modes", () => {
  it("bootMode 'resume' starts UNLOCKED with no prompt (stay logged in)", async () => {
    const device = makeFakeDevice({ hasRecord: true, activeId: owner });
    const h = makeHarness({ bootMode: "resume", device, resumedIdentity: owner });
    // main.ts resumes before mount:
    await h.session.resumeIdentity(OWNER, owner);
    const { getByText, getByRole, queryByLabelText } = renderApp(h.deps);
    await waitFor(() => getByText("Lock")); // straight into the app
    expect(queryByLabelText("Passphrase")).toBeNull();
    expect(queryByLabelText("Device password")).toBeNull();
    // The boot-resume effect runs the post-unlock contacts refresh, so the roster loads
    // without any prompt (stay-logged-in is a full resume, not a half state).
    await waitFor(() => getByRole("button", { name: /^bob/ }));
  });

  it("bootMode 'quick' shows the custom-password screen; the right password unlocks", async () => {
    const device = makeFakeDevice({ hasRecord: true });
    const h = makeHarness({ bootMode: "quick", device });
    const { getByLabelText, getByText, getByTestId } = renderApp(h.deps);

    // Quick-unlock screen, NOT the passphrase login.
    getByLabelText("Device password");
    fireEvent.input(getByLabelText("Device password"), { target: { value: QUICK_PW } });
    fireEvent.click(getByTestId("sc-quick-unlock"));
    await waitFor(() => getByText("Lock")); // unlocked
  });

  it("a WRONG custom password fails closed: stays on the quick screen with a calm error", async () => {
    const device = makeFakeDevice({ hasRecord: true });
    const h = makeHarness({ bootMode: "quick", device });
    const { getByLabelText, getByTestId, getByText, queryByText } = renderApp(h.deps);

    fireEvent.input(getByLabelText("Device password"), { target: { value: "WRONG" } });
    fireEvent.click(getByTestId("sc-quick-unlock"));
    await waitFor(() => getByText(/Could not unlock/i));
    // Still on the quick screen (the device-password field is still present), NOT unlocked.
    getByLabelText("Device password");
    expect(queryByText("Lock")).toBeNull();
  });
});

describe("App quick-unlock — recovery + forget", () => {
  it("'Use my passphrase instead' falls back to the passphrase login", async () => {
    const device = makeFakeDevice({ hasRecord: true });
    const h = makeHarness({ bootMode: "quick", device });
    const { getByTestId, getByLabelText } = renderApp(h.deps);

    fireEvent.click(getByTestId("sc-use-passphrase"));
    await waitFor(() => getByLabelText("Passphrase")); // classic login now
  });

  it("'Forget this device' (from the quick screen) wipes records and shows the passphrase login", async () => {
    const device = makeFakeDevice({ hasRecord: true });
    const h = makeHarness({ bootMode: "quick", device });
    const { getByTestId, getByLabelText } = renderApp(h.deps);

    fireEvent.click(getByTestId("sc-forget-device-alt"));
    await waitFor(() => getByLabelText("Passphrase"));
    expect(device.calls.forget).toBe(1);
    expect(await device.hasQuickUnlock()).toBe(false);
  });
});

describe("App quick-unlock — idle lock invalidates the active session", () => {
  it("the idle TIMER invalidates the active session and lands on the quick-unlock screen", async () => {
    const device = makeFakeDevice({ hasRecord: true });
    const h = makeHarness({ bootMode: "passphrase", device });
    const { getByLabelText, getByText, getByTestId } = renderApp(h.deps);

    // Unlock with the passphrase (a record already exists, so no setup step).
    fireEvent.input(getByLabelText("Passphrase"), { target: { value: PASS } });
    fireEvent.click(getByText("Unlock"));
    await waitFor(() => getByText("Lock"));

    // Fire the inactivity timer -> full teardown + active-session invalidation + quick screen.
    h.fireIdle();
    await waitFor(() => getByTestId("sc-quick-unlock"));
    expect(device.calls.invalidate).toBeGreaterThanOrEqual(1);
    expect(device.peekActive()).toBeNull(); // active session gone -> refresh needs the PW
  });
});
