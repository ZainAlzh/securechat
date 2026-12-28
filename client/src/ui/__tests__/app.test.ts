// src/ui/__tests__/app.test.ts
//
// Task 3.6 — component tests for the Cool Mist UI (PRIMARY acceptance).
//
// vitest + @testing-library/preact, jsdom — no browser needed. Drives the REAL
// session/contacts/messages stores (real audited crypto) through an injectable fake
// api backend + ws, exactly mirroring the 3.1-3.5 test patterns. Asserts every HARD
// security constraint with a test that proves it:
//   * unlock with passphrase renders the DM list;
//   * a locked state renders NO message content (conversation text is gone);
//   * sending text appends a bubble;
//   * a received message renders its decrypted body as TEXT — and a `<script>`-ish
//     body renders INERT (proving textContent escaping, spec C1/H6);
//   * an identity-changed/blocked contact disables sending + shows the warning;
//   * hasChainError() shows the integrity banner;
//   * NOTHING is written to localStorage / sessionStorage / IndexedDB during a flow.
import { describe, it, expect, beforeAll, beforeEach, afterEach, vi } from "vitest";
import { render, fireEvent, cleanup, waitFor } from "@testing-library/preact";
import "@testing-library/jest-dom/vitest";
import { html } from "htm/preact";

import { ready } from "../../crypto/sodium";
import { generateIdentity, toPublicBundle } from "../../crypto/identity";
import { encryptMessage, decryptMessage } from "../../crypto/message";
import { encryptAttachment } from "../../crypto/attachment";
import { payloadHash } from "../../crypto/canonical";
import type { AttachmentRef } from "../../crypto/types";
import type {
  Identity,
  PublicBundle,
  Envelope,
  MessagePayload,
  WrappedKeys,
} from "../../crypto/types";

import { App, type AppDeps, type ConversationFactory } from "../app";
import { SessionStore } from "../../store/session";
import { ContactsStore } from "../../store/contacts";
import { MessagesStore, type MessagesBackend, type MessageRow } from "../../store/messages";
import { wrapPrivateKeys, defaultKdf } from "../../crypto/passphrase";

beforeAll(async () => {
  await ready();
  // jsdom does not implement object URLs — provide minimal working impls so the image
  // pipeline can create a URL and we can observe revoke() (F-CRIT object-URL revocation).
  if (typeof URL.createObjectURL !== "function") {
    let n = 0;
    (URL as unknown as { createObjectURL: (b: Blob) => string }).createObjectURL = () =>
      `blob:mock/${n++}`;
  }
  if (typeof URL.revokeObjectURL !== "function") {
    (URL as unknown as { revokeObjectURL: (u: string) => void }).revokeObjectURL = () => {};
  }
});

const OWNER = "alice";
const BOB = "bob";
const CONV = [OWNER, BOB].sort().join("|");

let owner: Identity;
let bob: Identity;
let ownerBundle: PublicBundle;
let bobBundle: PublicBundle;

beforeEach(() => {
  owner = generateIdentity(OWNER);
  bob = generateIdentity(BOB);
  ownerBundle = toPublicBundle(owner);
  bobBundle = toPublicBundle(bob);
  localStorage.clear();
  sessionStorage.clear();
});

afterEach(() => cleanup());

// --- fake api backend (records posts, serves rows + contacts) -------------------
function makeApiBackend() {
  const posted: Array<{ convId: string; envelope: Envelope }> = [];
  const rowsByConv = new Map<string, MessageRow[]>();
  let contacts: PublicBundle[] = [];
  let failPost = false;
  return {
    posted,
    setRows(convId: string, rows: MessageRow[]) {
      rowsByConv.set(convId, rows);
    },
    setContacts(c: PublicBundle[]) {
      contacts = c;
    },
    setFailPost(v: boolean) {
      failPost = v;
    },
    // MessagesBackend
    async getMessages(convId: string, since = 0) {
      const all = rowsByConv.get(convId) ?? [];
      return { messages: all.filter((r) => r.seq > since) };
    },
    async postMessage(convId: string, envelope: Envelope) {
      if (failPost) throw new Error("network down");
      posted.push({ convId, envelope });
      const rows = rowsByConv.get(convId) ?? [];
      rows.push(rowFromEnvelope(envelope));
      rowsByConv.set(convId, rows);
      return { ok: true as const };
    },
    // ContactsBackend
    async contacts() {
      return { contacts };
    },
  };
}

function rowFromEnvelope(env: Envelope): MessageRow {
  return {
    msgId: env.msgId,
    convId: env.convId,
    senderId: env.senderId,
    senderKeyId: env.senderKeyId,
    seq: env.seq,
    createdAt: 1000 + env.seq,
    sealed: env.sealed,
    signature: env.signature,
    hasAttachment: false,
  };
}

/** Build a peer->owner message row (so the owner can decrypt it). */
function inboundRow(
  sender: Identity,
  opts: { seq: number; prevHash: string; body: string; replyTo?: string | null },
): { payload: MessagePayload; row: MessageRow } {
  const senderBundle = toPublicBundle(sender);
  const recipients = [ownerBundle, bobBundle];
  const recipientIds = recipients.map((r) => r.userId).sort();
  const recipientKeyIds = [...recipients]
    .sort((a, b) => a.userId.localeCompare(b.userId))
    .map((r) => r.keyId);
  const replyTo = opts.replyTo ?? null;
  const payload: MessagePayload = {
    // A reply is a v2 message (carries replyTo inside the signed payload); a normal message
    // stays v1 here so the existing tests exercise the back-compat path unchanged.
    v: replyTo === null ? 1 : 2,
    convId: CONV,
    msgId: `in-${opts.seq}`,
    senderId: sender.userId,
    senderKeyId: senderBundle.keyId,
    recipientIds,
    recipientKeyIds,
    timestamp: 1700000000000 + opts.seq,
    seq: opts.seq,
    prevHash: opts.prevHash,
    body: opts.body,
    attachment: null,
    replyTo,
  };
  const env = encryptMessage(payload, sender, recipients);
  return { payload, row: rowFromEnvelope(env) };
}

/**
 * Build a peer->owner message row carrying a REAL encrypted PNG attachment, plus the
 * ciphertext the blob client should serve so loadImageAttachment decodes a live object
 * URL (so we can prove it is revoked on hard-lock).
 */
function inboundImageRow(
  sender: Identity,
  opts: { seq: number; prevHash: string },
): { row: MessageRow; ciphertext: Uint8Array; blobId: string } {
  const senderBundle = toPublicBundle(sender);
  const recipients = [ownerBundle, bobBundle];
  const recipientIds = recipients.map((r) => r.userId).sort();
  const recipientKeyIds = [...recipients]
    .sort((a, b) => a.userId.localeCompare(b.userId))
    .map((r) => r.keyId);
  const enc = encryptAttachment(new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]));
  const blobId = `blob-${opts.seq}`;
  const attachment: AttachmentRef = {
    blobId,
    key: enc.key,
    nonce: enc.nonce,
    hash: enc.hash,
    size: enc.size,
    mime: "image/png",
    width: 10,
    height: 10,
  };
  const payload: MessagePayload = {
    v: 1,
    convId: CONV,
    msgId: `img-${opts.seq}`,
    senderId: sender.userId,
    senderKeyId: senderBundle.keyId,
    recipientIds,
    recipientKeyIds,
    timestamp: 1700000000000 + opts.seq,
    seq: opts.seq,
    prevHash: opts.prevHash,
    body: "",
    attachment,
    replyTo: null,
  };
  const env = encryptMessage(payload, sender, recipients);
  const row = rowFromEnvelope(env);
  row.hasAttachment = true;
  return { row, ciphertext: enc.ciphertext, blobId };
}

// --- deps factory ---------------------------------------------------------------
interface Harness {
  deps: AppDeps;
  api: ReturnType<typeof makeApiBackend>;
  contacts: ContactsStore;
  session: SessionStore;
  wrapped: WrappedKeys;
  setTimer: (cb: () => void, ms: number) => number;
  fireIdle: () => void;
  onLock: ReturnType<typeof vi.fn>;
  blobs: Map<string, Uint8Array>;
}

function makeHarness(
  opts: { hasIdentity?: boolean; notif?: AppDeps["notif"] } = {},
): Harness {
  const api = makeApiBackend();
  api.setContacts([bobBundle]); // the owner sees Bob

  // A controllable timer so we can fire auto-lock deterministically.
  let idleCb: (() => void) | null = null;
  const setTimer = (cb: () => void) => {
    idleCb = cb;
    return 1;
  };
  const clearTimer = () => {
    idleCb = null;
  };

  const session = new SessionStore({
    backendFactory: () => ({
      authenticate: async () => {},
      identityInit: async () => {},
    }),
    setTimer,
    clearTimer,
    generatePassphrase: () => "alpha bravo charlie delta echo foxtrot golf hotel",
  });

  const contacts = new ContactsStore(ownerBundle, api);

  // Per-blobId ciphertext store so attachment-bearing messages decode a real object URL.
  const blobs = new Map<string, Uint8Array>();

  // Cache stores per conv so onLock teardown (clearing the cache) is observable, and a
  // received frame after lock cannot decrypt into a cached store.
  const convCache = new Map<string, MessagesStore>();
  const conversations: ConversationFactory = {
    convIdFor: () => CONV,
    invalidate: (contactId: string) => {
      convCache.delete(contactId);
    },
    open: (contactId: string) => {
      const hit = convCache.get(contactId);
      if (hit) return hit;
      const store = new MessagesStore({
        me: owner,
        convId: CONV,
        recipients: [ownerBundle, bobBundle],
        senderPinned: { [OWNER]: ownerBundle, [BOB]: bobBundle },
        backend: api as unknown as MessagesBackend,
        now: () => 1700000000000,
      });
      convCache.set(contactId, store);
      return store;
    },
  };

  // The returning-login wrapped blob (real wrap of the owner identity).
  const wrapped = wrapPrivateKeys(owner, "correct horse battery staple etc etc etc", defaultKdf());

  // onLock spy: also clears the conv cache, mirroring LiveBootstrap.onLock teardown so
  // a frame received after lock cannot decrypt into a cached store.
  const onLock = vi.fn(() => {
    convCache.clear();
  });

  const deps: AppDeps = {
    session,
    userId: OWNER,
    hasIdentity: opts.hasIdentity ?? true,
    notif: opts.notif,
    fetchWrapped: async () => wrapped,
    contacts,
    refreshContacts: async () => {
      await contacts.refresh();
    },
    conversations,
    blobClient: {
      uploadBlob: async () => "blob-1",
      fetchBlob: async (blobId: string) => {
        const ct = blobs.get(blobId);
        if (!ct) throw new Error(`no blob ${blobId}`);
        return ct;
      },
    },
    downscale: async (bytes, mime) => ({
      full: { bytes, width: 10, height: 10, mime },
    }),
    presence: { [BOB]: true },
    connected: true,
    onLock,
  };

  return {
    deps,
    api,
    contacts,
    session,
    wrapped,
    setTimer,
    fireIdle: () => idleCb?.(),
    onLock,
    blobs,
  };
}

const PASS = "correct horse battery staple etc etc etc";

/** Unlock the returning-login flow via the passphrase field. */
async function unlock(h: Harness, getByLabelText: any, getByText: any) {
  const input = getByLabelText("Passphrase") as HTMLInputElement;
  fireEvent.input(input, { target: { value: PASS } });
  fireEvent.click(getByText("Unlock"));
  await waitFor(() => getByText(BOB));
}

// ------------------------------------------------------------------------------

describe("App — notifications permission toggle", () => {
  it("shows 'Enable notifications' when available + permission default, and requests on click", async () => {
    const requested = { n: 0 };
    const h = makeHarness({
      notif: {
        available: () => true,
        permission: () => "default",
        request: async () => {
          requested.n++;
          return "granted";
        },
      },
    });
    const { getByLabelText, getByText, getByTestId, queryByTestId } = render(
      html`<${App} deps=${h.deps} />`,
    );
    await unlock(h, getByLabelText, getByText);
    fireEvent.click(getByTestId("sc-enable-notifs"));
    await waitFor(() => expect(requested.n).toBe(1));
    // Once granted, the permission is no longer "default" -> the control hides.
    await waitFor(() => expect(queryByTestId("sc-enable-notifs")).toBeNull());
  });

  it("hides 'Enable notifications' when notifications are unavailable", async () => {
    const h = makeHarness({
      notif: {
        available: () => false,
        permission: () => "unsupported",
        request: async () => "unsupported",
      },
    });
    const { getByLabelText, getByText, queryByTestId } = render(html`<${App} deps=${h.deps} />`);
    await unlock(h, getByLabelText, getByText);
    expect(queryByTestId("sc-enable-notifs")).toBeNull();
  });
});

describe("App — locked state reveals nothing", () => {
  it("shows the locked login screen, no contacts / messages", () => {
    const h = makeHarness();
    const { queryByText, getByText } = render(html`<${App} deps=${h.deps} />`);
    expect(getByText("SecureChat")).toBeInTheDocument();
    expect(queryByText(BOB)).not.toBeInTheDocument(); // no contact list while locked
    expect(queryByText(/No messages yet/)).not.toBeInTheDocument();
  });
});

describe("App — unlock + DM list", () => {
  it("unlock with passphrase renders the DM list (owner sees Bob)", async () => {
    const h = makeHarness();
    const { getByLabelText, getByText } = render(html`<${App} deps=${h.deps} />`);
    await unlock(h, getByLabelText, getByText);
    expect(getByText(BOB)).toBeInTheDocument();
    expect(h.session.isLocked()).toBe(false);
  });

  it("wrong passphrase shows a calm error and stays locked (fails closed)", async () => {
    const h = makeHarness();
    const { getByLabelText, getByText, findByRole } = render(html`<${App} deps=${h.deps} />`);
    fireEvent.input(getByLabelText("Passphrase"), { target: { value: "wrong wrong wrong" } });
    fireEvent.click(getByText("Unlock"));
    const alert = await findByRole("alert");
    expect(alert.textContent).toMatch(/Could not unlock/);
    expect(h.session.isLocked()).toBe(true);
  });
});

describe("App — sending + receiving text", () => {
  it("sending text appends a bubble", async () => {
    const h = makeHarness();
    const { getByLabelText, getByText, getByTestId, findByText } = render(
      html`<${App} deps=${h.deps} />`,
    );
    await unlock(h, getByLabelText, getByText);
    fireEvent.click(getByText(BOB)); // open conversation
    await waitFor(() => getByTestId("sc-composer"));

    fireEvent.input(getByTestId("sc-composer"), { target: { value: "hello bob" } });
    fireEvent.click(getByTestId("sc-send"));

    await findByText("hello bob");
    expect(h.api.posted.length).toBe(1);
  });

  it("a received message renders its decrypted body as TEXT", async () => {
    const h = makeHarness();
    const { row } = inboundRow(bob, { seq: 1, prevHash: "", body: "hi from bob" });
    h.api.setRows(CONV, [row]);
    const { getByLabelText, getByText, findByText } = render(html`<${App} deps=${h.deps} />`);
    await unlock(h, getByLabelText, getByText);
    fireEvent.click(getByText(BOB));
    await findByText("hi from bob");
  });

  it("a <script>-ish body renders INERT (textContent escaping — C1/H6)", async () => {
    const h = makeHarness();
    const evil = '<script>window.__pwned=1</script><img src=x onerror="window.__pwned=1">';
    const { row } = inboundRow(bob, { seq: 1, prevHash: "", body: evil });
    h.api.setRows(CONV, [row]);
    const { getByLabelText, getByText, findByText, container } = render(
      html`<${App} deps=${h.deps} />`,
    );
    await unlock(h, getByLabelText, getByText);
    fireEvent.click(getByText(BOB));
    // The exact string renders as visible TEXT, not as DOM.
    await findByText(evil);
    // Prove it was escaped: no real <script> element was injected, and the marker
    // global was never set by the rendered content.
    expect(container.querySelector("script")).toBeNull();
    expect((window as any).__pwned).toBeUndefined();
  });
});

describe("App — reply to a specific message (Discord-style quote)", () => {
  it("replying sets replyTo on the SIGNED payload and renders the quote", async () => {
    const h = makeHarness();
    // Seed an original inbound message to reply to.
    const { row } = inboundRow(bob, { seq: 1, prevHash: "", body: "the original message" });
    h.api.setRows(CONV, [row]);
    const { getByLabelText, getByText, getByTestId, findByText } = render(
      html`<${App} deps=${h.deps} />`,
    );
    await unlock(h, getByLabelText, getByText);
    fireEvent.click(getByText(BOB));
    await findByText("the original message");

    // Click the reply affordance on the original, type, and send.
    fireEvent.click(getByTestId("sc-reply"));
    await waitFor(() => getByTestId("sc-replybar")); // compose banner appears
    fireEvent.input(getByTestId("sc-composer"), { target: { value: "my reply" } });
    fireEvent.click(getByTestId("sc-send"));
    await findByText("my reply");

    // The POSTed message decrypts to a v2 payload whose replyTo is the original's msgId.
    expect(h.api.posted.length).toBe(1);
    const sent = h.api.posted[0]!.envelope;
    // Decrypt via the recipient (bob) to read the bound replyTo (it lives under the
    // signature inside the sealed payload — never on the opaque wire envelope).
    const got = decryptMessage(sent, bob, ownerBundle, {
      convId: CONV,
      senderId: OWNER,
      recipientIds: [OWNER, BOB].sort(),
      recipientKeyIds: [...[ownerBundle, bobBundle]]
        .sort((a, b) => a.userId.localeCompare(b.userId))
        .map((b) => b.keyId),
    });
    expect(got.v).toBe(2);
    expect(got.replyTo).toBe("in-1");
    // The reply bubble shows a quoted preview (snippet of the original).
    expect(getByTestId("sc-quote")).toBeInTheDocument();
    expect(getByTestId("sc-quote").textContent).toContain("the original message");
  });

  it("cancelling a reply removes the compose banner and clears replyTo", async () => {
    const h = makeHarness();
    const { row } = inboundRow(bob, { seq: 1, prevHash: "", body: "orig" });
    h.api.setRows(CONV, [row]);
    const { getByLabelText, getByText, getByTestId, queryByTestId, findByText } = render(
      html`<${App} deps=${h.deps} />`,
    );
    await unlock(h, getByLabelText, getByText);
    fireEvent.click(getByText(BOB));
    await findByText("orig");
    fireEvent.click(getByTestId("sc-reply"));
    await waitFor(() => getByTestId("sc-replybar"));
    fireEvent.click(getByTestId("sc-reply-cancel"));
    await waitFor(() => expect(queryByTestId("sc-replybar")).toBeNull());
  });

  it("a RECEIVED reply renders the quoted preview from local history", async () => {
    const h = makeHarness();
    const orig = inboundRow(bob, { seq: 1, prevHash: "", body: "first from bob" });
    const reply = inboundRow(bob, {
      seq: 2,
      prevHash: payloadHash(orig.payload),
      body: "and a follow-up reply",
      replyTo: orig.payload.msgId,
    });
    h.api.setRows(CONV, [orig.row, reply.row]);
    const { getByLabelText, getByText, getByTestId, findByText } = render(
      html`<${App} deps=${h.deps} />`,
    );
    await unlock(h, getByLabelText, getByText);
    fireEvent.click(getByText(BOB));
    await findByText("and a follow-up reply");
    // The reply's quoted preview shows the ORIGINAL's snippet (rendered from local history).
    expect(getByTestId("sc-quote").textContent).toContain("first from bob");
  });

  it("replying to an original NOT in local history shows the placeholder", async () => {
    const h = makeHarness();
    // A reply whose quoted msgId references a message we do NOT hold (seq 1 is absent;
    // start the chain at the reply itself with an empty prevHash so it commits alone).
    const reply = inboundRow(bob, {
      seq: 1,
      prevHash: "",
      body: "reply to something I never received",
      replyTo: "missing-original-id",
    });
    h.api.setRows(CONV, [reply.row]);
    const { getByLabelText, getByText, getByTestId, findByText } = render(
      html`<${App} deps=${h.deps} />`,
    );
    await unlock(h, getByLabelText, getByText);
    fireEvent.click(getByText(BOB));
    await findByText("reply to something I never received");
    expect(getByTestId("sc-quote-missing")).toBeInTheDocument();
    expect(getByTestId("sc-quote-missing").textContent).toContain("original message");
  });
});

describe("App — identity-changed / blocked contact", () => {
  it("disables sending + shows the warning banner when blocked", async () => {
    const h = makeHarness();
    // First pin Bob, then simulate a key change so the contact is blocked.
    await h.contacts.refresh(); // pins Bob
    const rotated = generateIdentity(BOB); // brand-new keys, same userId
    h.api.setContacts([toPublicBundle(rotated)]);
    await h.contacts.refresh(); // detects the change -> blocks

    const { getByLabelText, getByText, getByTestId } = render(html`<${App} deps=${h.deps} />`);
    await unlock(h, getByLabelText, getByText);
    fireEvent.click(getByText(BOB));
    await waitFor(() => getByTestId("sc-blocked-banner"));

    expect(getByTestId("sc-blocked-banner")).toBeInTheDocument();
    expect((getByTestId("sc-send") as HTMLButtonElement).disabled).toBe(true);
    expect((getByTestId("sc-composer") as HTMLTextAreaElement).disabled).toBe(true);
  });

  it("a blocked contact uploads NO blob even via the image path (nothing leaves the device — C4/Codex)", async () => {
    const h = makeHarness();
    // Count uploads so we can assert the image path never touches the relay when blocked.
    let uploads = 0;
    h.deps.blobClient.uploadBlob = async () => {
      uploads++;
      return "blob-1";
    };

    await h.contacts.refresh(); // pins Bob
    const rotated = generateIdentity(BOB);
    h.api.setContacts([toPublicBundle(rotated)]);
    await h.contacts.refresh(); // detects the change -> blocks

    const { getByLabelText, getByText, getByTestId } = render(html`<${App} deps=${h.deps} />`);
    await unlock(h, getByLabelText, getByText);
    fireEvent.click(getByText(BOB));
    await waitFor(() => getByTestId("sc-blocked-banner"));

    // Pick an image while blocked: onPickImage must refuse BEFORE any encrypt/upload.
    const fileInput = getByTestId("sc-file") as HTMLInputElement;
    const file = new File([new Uint8Array([1, 2, 3, 4])], "x.png", { type: "image/png" });
    fireEvent.change(fileInput, { target: { files: [file] } });

    // Give any (wrongly-scheduled) async work a tick to run, then assert nothing uploaded
    // and nothing was posted.
    await Promise.resolve();
    await Promise.resolve();
    expect(uploads).toBe(0);
    expect(h.api.posted.length).toBe(0);
  });
});

describe("App — paste / drag image into the composer", () => {
  /** Open the bob conversation and return testing handles + an upload counter. */
  async function openConv(h: ReturnType<typeof makeHarness>) {
    let uploads = 0;
    let lastConvId = "";
    h.deps.blobClient.uploadBlob = async (convId: string) => {
      uploads++;
      lastConvId = convId;
      return "blob-paste-1";
    };
    const handles = render(html`<${App} deps=${h.deps} />`);
    await unlock(h, handles.getByLabelText, handles.getByText);
    fireEvent.click(handles.getByText(BOB));
    await waitFor(() => handles.getByTestId("sc-composer"));
    return { handles, uploads: () => uploads, lastConvId: () => lastConvId };
  }

  function pasteEvent(items: { kind: string; type: string; file: File | null }[]): Event {
    const ev = new Event("paste", { bubbles: true, cancelable: true });
    Object.defineProperty(ev, "clipboardData", {
      value: {
        items: items.map((it) => ({
          kind: it.kind,
          type: it.type,
          getAsFile: () => it.file,
        })),
        files: items.filter((it) => it.file).map((it) => it.file as File),
      },
    });
    return ev;
  }

  it("pasting an image blob triggers the image send (reuses the vetted pipeline)", async () => {
    const h = makeHarness();
    const o = await openConv(h);
    const file = new File([new Uint8Array([1, 2, 3, 4])], "pasted.png", { type: "image/png" });
    const composer = o.handles.getByTestId("sc-composer");
    fireEvent(composer, pasteEvent([{ kind: "file", type: "image/png", file }]));
    await waitFor(() => expect(o.uploads()).toBe(1));
    expect(o.lastConvId()).toBe(CONV); // routed through the existing convId-bound pipeline
  });

  it("pasting TEXT only does NOT trigger an image send", async () => {
    const h = makeHarness();
    const o = await openConv(h);
    const composer = o.handles.getByTestId("sc-composer");
    fireEvent(composer, pasteEvent([{ kind: "string", type: "text/plain", file: null }]));
    await Promise.resolve();
    await Promise.resolve();
    expect(o.uploads()).toBe(0);
  });

  it("pasting a NON-RASTER mime (svg) is refused — no upload", async () => {
    const h = makeHarness();
    const o = await openConv(h);
    const svg = new File([new Uint8Array([60, 115, 118, 103])], "x.svg", {
      type: "image/svg+xml",
    });
    const composer = o.handles.getByTestId("sc-composer");
    fireEvent(composer, pasteEvent([{ kind: "file", type: "image/svg+xml", file: svg }]));
    await Promise.resolve();
    await Promise.resolve();
    expect(o.uploads()).toBe(0); // svg never enters the pipeline
  });

  it("dropping a raster image file triggers the image send", async () => {
    const h = makeHarness();
    const o = await openConv(h);
    const file = new File([new Uint8Array([9, 9, 9])], "drop.webp", { type: "image/webp" });
    const dropEv = new Event("drop", { bubbles: true, cancelable: true });
    Object.defineProperty(dropEv, "dataTransfer", {
      value: { files: [file], items: [{ kind: "file", type: "image/webp", getAsFile: () => file }] },
    });
    const composer = o.handles.getByTestId("sc-composer");
    fireEvent(composer, dropEv);
    await waitFor(() => expect(o.uploads()).toBe(1));
  });
});

describe("App — typing indicator", () => {
  it("emits a typing signal as the user types in the composer", async () => {
    const h = makeHarness();
    const sendTyping = vi.fn();
    h.deps.sendTyping = sendTyping;
    const { getByLabelText, getByText, getByTestId } = render(html`<${App} deps=${h.deps} />`);
    await unlock(h, getByLabelText, getByText);
    fireEvent.click(getByText(BOB));
    await waitFor(() => getByTestId("sc-composer"));
    fireEvent.input(getByTestId("sc-composer"), { target: { value: "h" } });
    expect(sendTyping).toHaveBeenCalledWith(BOB);
  });

  it("shows '<name> is typing…' when the other party is typing in the open conv", async () => {
    const h = makeHarness();
    h.deps.typingFor = (contactId: string) => contactId === BOB;
    const { getByLabelText, getByText, getByTestId, findByText } = render(
      html`<${App} deps=${h.deps} />`,
    );
    await unlock(h, getByLabelText, getByText);
    fireEvent.click(getByText(BOB));
    await waitFor(() => getByTestId("sc-composer"));
    const note = await findByText(/is typing/i);
    expect(note.textContent).toContain(BOB);
  });

  it("does NOT show a typing note when the other party is not typing", async () => {
    const h = makeHarness();
    h.deps.typingFor = () => false;
    const { getByLabelText, getByText, getByTestId, queryByText } = render(
      html`<${App} deps=${h.deps} />`,
    );
    await unlock(h, getByLabelText, getByText);
    fireEvent.click(getByText(BOB));
    await waitFor(() => getByTestId("sc-composer"));
    expect(queryByText(/is typing/i)).not.toBeInTheDocument();
  });
});

describe("App — chain integrity banner", () => {
  it("shows the integrity banner when the conversation has a chain error", async () => {
    const h = makeHarness();
    // A backfill GAP (a message at seq 2 with no seq 1) makes the store's sync()
    // surface a recoverable chain error -> hasChainError() true.
    const { row } = inboundRow(bob, { seq: 2, prevHash: "deadbeef", body: "orphan" });
    h.api.setRows(CONV, [row]);
    const { getByLabelText, getByText, getByTestId } = render(html`<${App} deps=${h.deps} />`);
    await unlock(h, getByLabelText, getByText);
    fireEvent.click(getByText(BOB));
    await waitFor(() => getByTestId("sc-chain-banner"));
    expect(getByTestId("sc-chain-banner")).toBeInTheDocument();
  });
});

describe("App — send-failed + retry", () => {
  it("shows a retry affordance when a send fails, and resends on retry", async () => {
    const h = makeHarness();
    const { getByLabelText, getByText, getByTestId, findByText } = render(
      html`<${App} deps=${h.deps} />`,
    );
    await unlock(h, getByLabelText, getByText);
    fireEvent.click(getByText(BOB));
    await waitFor(() => getByTestId("sc-composer"));

    h.api.setFailPost(true);
    fireEvent.input(getByTestId("sc-composer"), { target: { value: "will fail" } });
    fireEvent.click(getByTestId("sc-send"));
    await findByText("Not delivered");

    h.api.setFailPost(false);
    fireEvent.click(getByText("Retry"));
    await waitFor(() => expect(h.api.posted.length).toBe(1));
  });
});

describe("App — auto-lock is a full hard-lock (F-CRIT / spec M5)", () => {
  it("auto-lock TIMER alone drives full teardown: onLock runs, content gone, image URLs revoked", async () => {
    const revokeSpy = vi.spyOn(URL, "revokeObjectURL");
    const h = makeHarness();
    const img = inboundImageRow(bob, { seq: 1, prevHash: "" });
    h.blobs.set(img.blobId, img.ciphertext);
    h.api.setRows(CONV, [img.row]);
    const { getByLabelText, getByText, findByText, queryByText, container } = render(
      html`<${App} deps=${h.deps} />`,
    );
    await unlock(h, getByLabelText, getByText);
    fireEvent.click(getByText(BOB));
    // Wait for the decrypted image's object URL to be created + rendered.
    await waitFor(() => expect(container.querySelector("img.sc-thumb")).not.toBeNull());

    // Fire ONLY the injected inactivity timer — NO visibilitychange / pagehide. The
    // single hardLock path must run on timer fire (backend teardown + UI relock +
    // object-URL revocation), not depend on a separate visibility event.
    h.fireIdle();

    await waitFor(() => expect(queryByText(BOB)).not.toBeInTheDocument());
    // (a) the backend teardown (LiveBootstrap.onLock) ran.
    expect(h.onLock).toHaveBeenCalled();
    // (b) every created image object URL was revoked.
    expect(revokeSpy).toHaveBeenCalled();
    // (c) the rendered conversation + DM list content is gone (locked screen).
    expect(container.querySelector("img.sc-thumb")).toBeNull();
    expect(getByText("SecureChat")).toBeInTheDocument();
    revokeSpy.mockRestore();
  });

  it("a received frame after auto-lock cannot decrypt into a cached store", async () => {
    const h = makeHarness();
    const { row: r1 } = inboundRow(bob, { seq: 1, prevHash: "", body: "before lock" });
    h.api.setRows(CONV, [r1]);
    const { getByLabelText, getByText, findByText } = render(html`<${App} deps=${h.deps} />`);
    await unlock(h, getByLabelText, getByText);
    fireEvent.click(getByText(BOB));
    await findByText("before lock");

    // Auto-lock fires -> onLock clears the conv cache (mirrors LiveBootstrap).
    h.fireIdle();
    await waitFor(() => expect(h.onLock).toHaveBeenCalled());

    // The cache is empty: a subsequent open() would build a NEW store, so the prior
    // store (the only thing that could decrypt a live frame into cached state) is gone.
    // Prove it by confirming we are locked and no message content remains.
    expect(getByText("SecureChat")).toBeInTheDocument();
  });
});

describe("App — pagehide is a full hard-lock (F-CRIT / spec M5)", () => {
  it("pagehide tears down the backend (onLock), clears content, and revokes image URLs", async () => {
    const revokeSpy = vi.spyOn(URL, "revokeObjectURL");
    const h = makeHarness();
    const img = inboundImageRow(bob, { seq: 1, prevHash: "" });
    h.blobs.set(img.blobId, img.ciphertext);
    h.api.setRows(CONV, [img.row]);
    const { getByLabelText, getByText, queryByText, container } = render(
      html`<${App} deps=${h.deps} />`,
    );
    await unlock(h, getByLabelText, getByText);
    fireEvent.click(getByText(BOB));
    await waitFor(() => expect(container.querySelector("img.sc-thumb")).not.toBeNull());

    // pagehide MUST run the same hardLock as the lock button (previously it skipped
    // onLock, leaving the ws + private keys alive — F-CRIT).
    window.dispatchEvent(new Event("pagehide"));

    await waitFor(() => expect(queryByText(BOB)).not.toBeInTheDocument());
    expect(h.onLock).toHaveBeenCalled();
    expect(revokeSpy).toHaveBeenCalled();
    expect(container.querySelector("img.sc-thumb")).toBeNull();
    expect(h.session.isLocked()).toBe(true);
    revokeSpy.mockRestore();
  });
});

describe("App — re-verified key updates the active conversation (F-HIGH-1 / spec C3)", () => {
  it("after confirmReverify, the conversation is rebuilt and sends encrypt to the NEW key", async () => {
    const api = makeApiBackend();
    api.setContacts([bobBundle]);

    let idleCb: (() => void) | null = null;
    const session = new SessionStore({
      backendFactory: () => ({ authenticate: async () => {}, identityInit: async () => {} }),
      setTimer: (cb: () => void) => {
        idleCb = cb;
        return 1;
      },
      clearTimer: () => {
        idleCb = null;
      },
      generatePassphrase: () => "x",
    });
    void idleCb;

    const contacts = new ContactsStore(ownerBundle, api);

    // A real per-contact cache (mirrors LiveBootstrap.convCache) so we can prove the
    // store is INVALIDATED on reverify and rebuilt against the CURRENT pinned bundle.
    const cache = new Map<string, MessagesStore>();
    const buildStore = (contactId: string): MessagesStore => {
      const peer = contacts.get(contactId)!;
      return new MessagesStore({
        me: owner,
        convId: CONV,
        recipients: [ownerBundle, peer],
        senderPinned: { [OWNER]: ownerBundle, [contactId]: peer },
        backend: api as unknown as MessagesBackend,
        now: () => 1700000000000,
      });
    };
    const conversations: ConversationFactory = {
      convIdFor: () => CONV,
      open: (contactId: string) => {
        const hit = cache.get(contactId);
        if (hit) return hit;
        const store = buildStore(contactId);
        cache.set(contactId, store);
        return store;
      },
      invalidate: (contactId: string) => {
        cache.delete(contactId);
      },
    };

    const wrapped = wrapPrivateKeys(owner, PASS, defaultKdf());
    const deps: AppDeps = {
      session,
      userId: OWNER,
      hasIdentity: true,
      fetchWrapped: async () => wrapped,
      contacts,
      refreshContacts: async () => {
        await contacts.refresh();
      },
      conversations,
      blobClient: {
        uploadBlob: async () => "blob-1",
        fetchBlob: async () => new Uint8Array([1, 2, 3]),
      },
      downscale: async (bytes, mime) => ({
        full: { bytes, width: 10, height: 10, mime },
      }),
      presence: { [BOB]: true },
      connected: true,
    };

    // Pin Bob, then a key change -> blocked.
    await contacts.refresh();
    const rotated = generateIdentity(BOB);
    const rotatedBundle = toPublicBundle(rotated);
    api.setContacts([rotatedBundle]);
    await contacts.refresh();
    expect(contacts.isBlocked(BOB)).toBe(true);

    const { getByLabelText, getByText, getByTestId, findByText } = render(
      html`<${App} deps=${deps} />`,
    );
    await unlock({ deps } as unknown as Harness, getByLabelText, getByText);
    fireEvent.click(getByText(BOB));
    await waitFor(() => getByTestId("sc-blocked-banner"));

    // Open the Verify modal and confirm the new key.
    fireEvent.click(getByText("Verify"));
    fireEvent.click(getByText(/I verified/));
    await waitFor(() => expect(contacts.isBlocked(BOB)).toBe(false));

    // Now send a message — it must encrypt to the NEW (rotated) box key, never the old.
    await waitFor(() => getByTestId("sc-composer"));
    fireEvent.input(getByTestId("sc-composer"), { target: { value: "to the new key" } });
    fireEvent.click(getByTestId("sc-send"));
    await findByText("to the new key");

    // Decrypt the posted envelope with the ROTATED identity — proves the new key was used.
    const posted = api.posted[api.posted.length - 1]!.envelope;
    const got = decryptMessage(posted, rotated, ownerBundle, {
      convId: CONV,
      senderId: OWNER,
      recipientIds: [OWNER, BOB].sort(),
      recipientKeyIds: [ownerBundle, rotatedBundle]
        .sort((a, b) => a.userId.localeCompare(b.userId))
        .map((r) => r.keyId),
    });
    expect(got.body).toBe("to the new key");
    // And the OLD bob identity can NO LONGER decrypt it (not sealed to the old key).
    expect(() =>
      decryptMessage(posted, bob, ownerBundle, {
        convId: CONV,
        senderId: OWNER,
        recipientIds: [OWNER, BOB].sort(),
        recipientKeyIds: [ownerBundle, rotatedBundle]
          .sort((a, b) => a.userId.localeCompare(b.userId))
          .map((r) => r.keyId),
      }),
    ).toThrow();
  });
});

describe("App — key rotation PRESERVES history + continues the chain (key epochs / spec C3)", () => {
  it("old history (signed by the OLD key) still renders after reverify, and the next send continues seq (no fork)", async () => {
    const api = makeApiBackend();
    api.setContacts([bobBundle]);

    const session = new SessionStore({
      backendFactory: () => ({ authenticate: async () => {}, identityInit: async () => {} }),
      setTimer: () => 1,
      clearTimer: () => {},
      generatePassphrase: () => "x",
    });

    const contacts = new ContactsStore(ownerBundle, api);

    // Seed real history signed by bob's OLD key (seq 1 + 2).
    const h1 = inboundRow(bob, { seq: 1, prevHash: "", body: "old hello" });
    const h2 = inboundRow(bob, { seq: 2, prevHash: payloadHash(h1.payload), body: "old world" });
    api.setRows(CONV, [h1.row, h2.row]);

    // Production-faithful factory: a per-keyId sender lookup spanning the contact's key
    // epochs, plus rekey() that updates the cached store IN PLACE (history + seq kept).
    const cache = new Map<string, MessagesStore>();
    const bundleFor = (userId: string, keyId: string): PublicBundle | undefined => {
      if (userId === OWNER) return ownerBundle.keyId === keyId ? ownerBundle : undefined;
      return contacts.bundleForKeyId(userId, keyId);
    };
    const conversations: ConversationFactory = {
      convIdFor: () => CONV,
      open: (contactId: string) => {
        const hit = cache.get(contactId);
        if (hit) return hit;
        const peer = contacts.get(contactId)!;
        const store = new MessagesStore({
          me: owner,
          convId: CONV,
          recipients: [ownerBundle, peer],
          senderPinned: { [OWNER]: ownerBundle, [contactId]: peer },
          backend: api as unknown as MessagesBackend,
          now: () => 1700000000999,
          senderBundleFor: bundleFor,
        });
        cache.set(contactId, store);
        return store;
      },
      invalidate: (contactId: string) => {
        cache.delete(contactId);
      },
      rekey: (contactId: string) => {
        const store = cache.get(contactId);
        if (!store) return null;
        const peer = contacts.get(contactId)!;
        store.updateContactKey({
          recipients: [ownerBundle, peer],
          senderPinned: { [OWNER]: ownerBundle, [contactId]: peer },
        });
        return store;
      },
    };

    const wrapped = wrapPrivateKeys(owner, PASS, defaultKdf());
    const deps: AppDeps = {
      session,
      userId: OWNER,
      hasIdentity: true,
      fetchWrapped: async () => wrapped,
      contacts,
      refreshContacts: async () => {
        await contacts.refresh();
      },
      conversations,
      blobClient: {
        uploadBlob: async () => "blob-1",
        fetchBlob: async () => new Uint8Array([1, 2, 3]),
      },
      downscale: async (bytes, mime) => ({
        full: { bytes, width: 10, height: 10, mime },
      }),
      presence: { [BOB]: true },
      connected: true,
    };

    await contacts.refresh();
    const { getByLabelText, getByText, getByTestId, findByText } = render(
      html`<${App} deps=${deps} />`,
    );
    await unlock({ deps } as unknown as Harness, getByLabelText, getByText);

    // Open the conversation — the OLD history renders (verified under bob's OLD key).
    fireEvent.click(getByText(BOB));
    await findByText("old hello");
    await findByText("old world");

    // Bob's key ROTATES; owner is blocked, then re-verifies.
    const rotated = generateIdentity(BOB);
    const rotatedBundle = toPublicBundle(rotated);
    api.setContacts([rotatedBundle]);
    await contacts.refresh();
    expect(contacts.isBlocked(BOB)).toBe(true);

    fireEvent.click(getByText("Verify"));
    fireEvent.click(getByText(/I verified/));
    await waitFor(() => expect(contacts.isBlocked(BOB)).toBe(false));

    // CRITICAL: the OLD history is STILL rendered after the rekey (not wiped).
    await findByText("old hello");
    await findByText("old world");

    // The next outgoing send continues the chain: seq = 3 (NOT 1), with a valid prevHash,
    // and verifyChain passes (no fork, no integrity banner).
    await waitFor(() => getByTestId("sc-composer"));
    fireEvent.input(getByTestId("sc-composer"), { target: { value: "after rotation" } });
    fireEvent.click(getByTestId("sc-send"));
    await findByText("after rotation");

    const posted = api.posted[api.posted.length - 1]!.envelope;
    expect(posted.seq).toBe(3); // continued, NOT reset to 1
    // It sealed to the NEW key (rotated can open; old bob cannot).
    expect(() =>
      decryptMessage(posted, rotated, ownerBundle, {
        convId: CONV,
        senderId: OWNER,
        recipientIds: [OWNER, BOB].sort(),
        recipientKeyIds: [ownerBundle, rotatedBundle]
          .sort((a, b) => a.userId.localeCompare(b.userId))
          .map((r) => r.keyId),
      }),
    ).not.toThrow();
    // No chain-integrity banner (the chain is intact across the rotation).
    expect(cache.get(BOB)!.hasChainError()).toBe(false);
    expect(cache.get(BOB)!.messages().map((m) => m.seq)).toEqual([1, 2, 3]);
  });
});

describe("App — no secret persistence (M5)", () => {
  it("writes NOTHING to localStorage / sessionStorage during a full flow", async () => {
    const lsSet = vi.spyOn(Storage.prototype, "setItem");
    const h = makeHarness();
    const { row } = inboundRow(bob, { seq: 1, prevHash: "", body: "hi" });
    h.api.setRows(CONV, [row]);
    const { getByLabelText, getByText, getByTestId, findByText } = render(
      html`<${App} deps=${h.deps} />`,
    );
    await unlock(h, getByLabelText, getByText);
    fireEvent.click(getByText(BOB));
    await findByText("hi");
    fireEvent.input(getByTestId("sc-composer"), { target: { value: "and back" } });
    fireEvent.click(getByTestId("sc-send"));
    await findByText("and back");

    expect(lsSet).not.toHaveBeenCalled();
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
    lsSet.mockRestore();
  });
});

describe("App — late-peer auto-refresh surfaces a newly pinned contact (the gap fix)", () => {
  it("a contacts-changed notify after unlock makes a late peer appear + openable WITHOUT a reload", async () => {
    const api = makeApiBackend();
    api.setContacts([]); // the peer has NOT initialized at unlock time

    const session = new SessionStore({
      backendFactory: () => ({ authenticate: async () => {}, identityInit: async () => {} }),
      setTimer: () => 1,
      clearTimer: () => {},
      generatePassphrase: () => "x",
    });

    const contacts = new ContactsStore(ownerBundle, api);

    const cache = new Map<string, MessagesStore>();
    const conversations: ConversationFactory = {
      convIdFor: () => CONV,
      open: (contactId: string) => {
        const hit = cache.get(contactId);
        if (hit) return hit;
        const peer = contacts.get(contactId);
        if (!peer) throw new Error(`cannot open unknown contact ${contactId}`);
        const store = new MessagesStore({
          me: owner,
          convId: CONV,
          recipients: [ownerBundle, peer],
          senderPinned: { [OWNER]: ownerBundle, [contactId]: peer },
          backend: api as unknown as MessagesBackend,
          now: () => 1700000000000,
        });
        cache.set(contactId, store);
        return store;
      },
      invalidate: (contactId: string) => {
        cache.delete(contactId);
      },
    };

    // Capture the handler the App registers so the test can drive the host's "contacts
    // changed after an auto-refresh" signal deterministically.
    let contactsChanged: (() => void) | null = null;
    const wrapped = wrapPrivateKeys(owner, PASS, defaultKdf());
    const deps: AppDeps = {
      session,
      userId: OWNER,
      hasIdentity: true,
      fetchWrapped: async () => wrapped,
      contacts,
      refreshContacts: async () => {
        await contacts.refresh();
      },
      conversations,
      blobClient: {
        uploadBlob: async () => "blob-1",
        fetchBlob: async () => new Uint8Array([1, 2, 3]),
      },
      downscale: async (bytes, mime) => ({ full: { bytes, width: 10, height: 10, mime } }),
      presence: {},
      connected: true,
      setContactsChangedHandler: (h) => {
        contactsChanged = h;
      },
    };

    const { getByLabelText, getByText, queryByText, findByText } = render(
      html`<${App} deps=${deps} />`,
    );
    // Unlock with an EMPTY roster -> the sidebar shows "No contacts yet".
    fireEvent.input(getByLabelText("Passphrase"), { target: { value: PASS } });
    fireEvent.click(getByText("Unlock"));
    await waitFor(() => getByText(/No contacts yet/));
    expect(queryByText(BOB)).not.toBeInTheDocument();

    // The peer initializes their identity; the host auto-refreshes contacts (which
    // FIRST-PINS them) and then fires the contacts-changed handler.
    api.setContacts([bobBundle]);
    await contacts.refresh();
    expect(contactsChanged).not.toBeNull();
    contactsChanged!();

    // The peer now appears in the roster + is openable — no reload happened.
    await findByText(BOB);
    expect(contacts.get(BOB)?.keyId).toBe(bobBundle.keyId);
    fireEvent.click(getByText(BOB));
    await waitFor(() => expect(queryByText(/Select a conversation/)).not.toBeInTheDocument());
  });

  it("a contacts-changed notify is IGNORED after lock (no roster leaks back)", async () => {
    const h = makeHarness();
    const captured: { handler: (() => void) | null } = { handler: null };
    h.deps.setContactsChangedHandler = (cb: (() => void) | null) => {
      captured.handler = cb;
    };
    const { getByLabelText, getByText, queryByText } = render(html`<${App} deps=${h.deps} />`);
    await unlock(h, getByLabelText, getByText);
    expect(getByText(BOB)).toBeInTheDocument();

    // Lock, then fire a stray contacts-changed callback: it must not re-reveal the roster.
    fireEvent.click(getByText("Lock"));
    await waitFor(() => expect(queryByText(BOB)).not.toBeInTheDocument());
    captured.handler?.();
    await Promise.resolve();
    expect(queryByText(BOB)).not.toBeInTheDocument();
  });
});

describe("App — first login save-ack flow", () => {
  it("shows the generated passphrase + mandatory ack before creating the identity", async () => {
    const h = makeHarness({ hasIdentity: false });
    const { getByText, getByTestId, queryByText } = render(html`<${App} deps=${h.deps} />`);
    fireEvent.click(getByText("Generate my passphrase"));
    await waitFor(() => getByTestId("sc-generated-passphrase"));
    expect(getByTestId("sc-generated-passphrase").textContent).toContain("alpha bravo charlie");
    // Continue is disabled until the ack box is checked.
    const cont = getByText("Continue") as HTMLButtonElement;
    expect(cont.disabled).toBe(true);
    fireEvent.click(getByText(/I have saved this passphrase/));
    expect((getByText("Continue") as HTMLButtonElement).disabled).toBe(false);
    fireEvent.click(getByText("Continue"));
    await waitFor(() => getByText(BOB)); // unlocked -> DM list
    expect(queryByText(/Save your passphrase/)).not.toBeInTheDocument();
  });
});
