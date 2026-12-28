// src/store/__tests__/live_bootstrap.test.ts
//
// Late-peer auto-refresh (the gap fix): a peer who initializes their identity AFTER we
// logged in must become pinned + openable WITHOUT a manual reload — while the C3/H4
// key-authenticity guarantees stay intact (a CHANGED key for an already-pinned contact
// is NEVER auto-adopted on refresh; only the user-gated confirmReverify adopts).
//
// These tests drive the REAL LiveBootstrap with the REAL ContactsStore (real audited
// crypto) and only the transport faked: an injected ApiClient whose /contacts roster
// the test controls per-call, and an injected WsClient whose onConnectionChange /
// onMessage the test fires by hand. No live server.
import { describe, it, expect, beforeAll, beforeEach, afterEach } from "vitest";
import { ready } from "../../crypto/sodium";
import { generateIdentity, toPublicBundle } from "../../crypto/identity";
import { encryptMessage } from "../../crypto/message";
import type { Envelope, Identity, MessagePayload, PublicBundle } from "../../crypto/types";
import type { ApiClient } from "../../api/client";
import type { MessageRow } from "../messages";
import type { WsClient, WsClientOptions } from "../../api/ws";
import { LiveBootstrap, convId } from "../live_bootstrap";

beforeAll(async () => {
  await ready();
});

let owner: Identity;
let ownerBundle: PublicBundle;

beforeEach(() => {
  owner = generateIdentity("alice");
  ownerBundle = toPublicBundle(owner);
  localStorage.clear();
  sessionStorage.clear();
});

/** A fake WsClient the test drives: connect() is a no-op; the test fires handlers. */
class FakeWs {
  connected = false;
  closed = false;
  /** Convs sendTyping() was called for, in order (proves the bootstrap calls through). */
  typingSent: string[] = [];
  constructor(readonly handlers: WsClientOptions) {}
  async connect(): Promise<void> {
    /* the test fires onConnectionChange / onMessage manually */
  }
  close(): void {
    this.closed = true;
  }
  sendTyping(convId: string): void {
    this.typingSent.push(convId);
  }
  fireConnect(c: boolean): void {
    this.handlers.onConnectionChange?.(c);
  }
  fireMessage(convId: string, envelope: unknown): void {
    this.handlers.onMessage?.(convId, envelope as never);
  }
  fireTyping(convId: string, userId: string): void {
    this.handlers.onTyping?.({ convId, userId });
  }
}

/** A fake ApiClient: only contacts() matters here; the roster is controllable. */
function makeApi(initial: PublicBundle[]) {
  let roster = initial;
  let calls = 0;
  let failOnce = false;
  const api = {
    async contacts() {
      calls++;
      if (failOnce) {
        failOnce = false;
        throw new Error("unreachable");
      }
      return { contacts: roster };
    },
    setRoster(r: PublicBundle[]) {
      roster = r;
    },
    /** Make the NEXT contacts() throw (simulates the server being unreachable). */
    failNext() {
      failOnce = true;
    },
    contactsCalls: () => calls,
  };
  return api;
}

interface Built {
  boot: LiveBootstrap;
  api: ReturnType<typeof makeApi>;
  ws: FakeWs;
  rerenders: () => number;
  contactsChanged: () => number;
  fireInterval: () => void;
  firePoll: () => void;
}

function build(initialRoster: PublicBundle[]): Built {
  const api = makeApi(initialRoster);
  let ws: FakeWs;
  let renders = 0;
  let changed = 0;
  let intervalCb: (() => void) | null = null; // the calm contacts refresh (>= 10s)
  let pollCb: (() => void) | null = null; // the HTTP polling fallback (< 10s)

  const boot = new LiveBootstrap("http://x", "ws://x", () => renders++, {
    apiFactory: () => api as unknown as ApiClient,
    wsFactory: (_origin, _api, handlers) => {
      ws = new FakeWs(handlers!) as unknown as FakeWs;
      return ws as unknown as WsClient;
    },
    // Route by cadence: the calm late-peer refresh (20s) vs the HTTP poll fallback (4s),
    // so tests can fire each independently (onUnlocked registers BOTH).
    setInterval: (cb, ms) => {
      if (ms >= 10_000) intervalCb = cb;
      else pollCb = cb;
      return 1 as unknown as ReturnType<typeof setInterval>;
    },
    clearInterval: () => {
      intervalCb = null;
      pollCb = null;
    },
  });
  boot.setContactsChangedHandler(() => changed++);
  boot.onUnlocked(owner);

  return {
    boot,
    api,
    ws: ws!,
    rerenders: () => renders,
    contactsChanged: () => changed,
    fireInterval: () => intervalCb?.(),
    firePoll: () => pollCb?.(),
  };
}

describe("LiveBootstrap — late-peer auto-refresh first-pins newly available peers", () => {
  it("a peer who publishes AFTER unlock becomes pinned + openable after a WS reconnect (no reload)", async () => {
    // At unlock the roster is EMPTY (the peer has not initialized yet).
    const built = build([]);
    await Promise.resolve(); // let the initial onUnlocked connect()/refresh settle
    expect(built.boot.getContacts().get("bob")).toBeUndefined();

    // The peer initializes their identity; the server now serves their bundle.
    const bob = toPublicBundle(generateIdentity("bob"));
    built.api.setRoster([bob]);

    // A WS (re)connect fires -> LiveBootstrap auto-refreshes contacts.
    built.ws.fireConnect(true);
    await Promise.resolve();
    await Promise.resolve();

    // The peer is now FIRST-PINNED (TOFU) and openable — without a manual reload.
    expect(built.boot.getContacts().get("bob")?.keyId).toBe(bob.keyId);
    expect(built.boot.getContacts().isBlocked("bob")).toBe(false);
    // The UI was notified to re-sync (roster appears) and re-rendered.
    expect(built.contactsChanged()).toBeGreaterThan(0);
    // And open() succeeds for the newly pinned peer.
    expect(() => built.boot.conversationFactory().open("bob")).not.toThrow();
  });

  it("the calm interval picks up a late peer while idle + connected (no reconnect, no frame)", async () => {
    const built = build([]);
    await Promise.resolve();

    const carol = toPublicBundle(generateIdentity("carol"));
    built.api.setRoster([carol]);

    built.fireInterval(); // the relaxed periodic refresh fires
    await Promise.resolve();
    await Promise.resolve();

    expect(built.boot.getContacts().get("carol")?.keyId).toBe(carol.keyId);
  });

  it("an inbound frame from a not-yet-pinned peer triggers a refresh that pins them", async () => {
    const built = build([]);
    await Promise.resolve();

    const bob = toPublicBundle(generateIdentity("bob"));
    built.api.setRoster([bob]);

    // A pushed frame for alice|bob arrives but we have no cached store / no pin yet.
    built.ws.fireMessage("alice|bob", { any: "envelope" });
    await Promise.resolve();
    await Promise.resolve();

    expect(built.boot.getContacts().get("bob")?.keyId).toBe(bob.keyId);
  });

  it("an inbound frame for an ALREADY-pinned peer does NOT trigger an extra refresh", async () => {
    const bob = toPublicBundle(generateIdentity("bob"));
    const built = build([bob]);
    // Drain the connect-time refresh.
    built.ws.fireConnect(true);
    await Promise.resolve();
    await Promise.resolve();
    const before = built.api.contactsCalls();

    // A frame for the already-pinned peer (user just hasn't opened the conversation):
    // no refresh storm.
    built.ws.fireMessage("alice|bob", { any: "envelope" });
    await Promise.resolve();
    await Promise.resolve();
    expect(built.api.contactsCalls()).toBe(before);
  });

  it("a frame for a conversation we are NOT a member of does not trigger a refresh", async () => {
    const built = build([]);
    await Promise.resolve();
    const before = built.api.contactsCalls();
    built.ws.fireMessage("carol|bob", { any: "envelope" }); // not our DM
    await Promise.resolve();
    await Promise.resolve();
    expect(built.api.contactsCalls()).toBe(before);
  });
});

describe("LiveBootstrap — HTTP polling fallback (WebSocket can't connect, e.g. behind a proxy)", () => {
  it("while the socket is down, status is 'polling' and the HTTP poll still pins a late peer", async () => {
    const built = build([]);
    await Promise.resolve();
    // The socket never connected -> we are in the HTTP fallback, NOT stuck offline.
    expect(built.boot.liveStatus()).toBe("polling");

    const bob = toPublicBundle(generateIdentity("bob"));
    built.api.setRoster([bob]);
    built.firePoll(); // the HTTP poll tick fires (plain HTTP, which a proxy forwards)
    await Promise.resolve();
    await Promise.resolve();

    expect(built.boot.getContacts().get("bob")?.keyId).toBe(bob.keyId);
    expect(built.boot.liveStatus()).toBe("polling");
  });

  it("does NOT poll over HTTP while the socket is live (the WS handles updates)", async () => {
    const bob = toPublicBundle(generateIdentity("bob"));
    const built = build([bob]);
    built.ws.fireConnect(true);
    await Promise.resolve();
    await Promise.resolve();
    expect(built.boot.liveStatus()).toBe("live");

    const before = built.api.contactsCalls();
    built.firePoll(); // connected => pollTick returns early; no HTTP round-trip
    await Promise.resolve();
    expect(built.api.contactsCalls()).toBe(before);
  });

  it("reports 'offline' when the HTTP fallback cannot reach the server", async () => {
    const built = build([]);
    await Promise.resolve();
    built.api.failNext(); // the next contacts() throws (server unreachable)
    built.firePoll();
    await Promise.resolve();
    await Promise.resolve();
    expect(built.boot.liveStatus()).toBe("offline");
  });
});

describe("LiveBootstrap — auto-refresh NEVER auto-adopts a changed key (spec C3/H4)", () => {
  it("a CHANGED key for an already-pinned contact stays BLOCKED on auto-refresh (no silent swap)", async () => {
    const bob1 = toPublicBundle(generateIdentity("bob"));
    const built = build([bob1]);
    // Connect-time refresh pins bob1.
    built.ws.fireConnect(true);
    await Promise.resolve();
    await Promise.resolve();
    expect(built.boot.getContacts().get("bob")?.keyId).toBe(bob1.keyId);
    expect(built.boot.getContacts().isBlocked("bob")).toBe(false);

    // The server now serves a DIFFERENT key for bob (swap / MITM / rotation).
    const bob2 = toPublicBundle(generateIdentity("bob"));
    expect(bob2.keyId).not.toBe(bob1.keyId);
    built.api.setRoster([bob2]);

    // Auto-refresh runs (reconnect) — it must BLOCK, NOT adopt the new key.
    built.ws.fireConnect(true);
    await Promise.resolve();
    await Promise.resolve();

    expect(built.boot.getContacts().isBlocked("bob")).toBe(true);
    // Still pinned to the ORIGINAL key — the new key is not trusted.
    expect(built.boot.getContacts().get("bob")?.keyId).toBe(bob1.keyId);
  });

  it("repeated auto-refreshes while a key change is pending never silently clear the block", async () => {
    const bob1 = toPublicBundle(generateIdentity("bob"));
    const built = build([bob1]);
    built.ws.fireConnect(true);
    await Promise.resolve();
    await Promise.resolve();

    const bob2 = toPublicBundle(generateIdentity("bob"));
    built.api.setRoster([bob2]);
    built.ws.fireConnect(true);
    await Promise.resolve();
    await Promise.resolve();
    expect(built.boot.getContacts().isBlocked("bob")).toBe(true);

    // Several more auto-refreshes (interval + reconnect) while the server keeps serving K2.
    built.fireInterval();
    await Promise.resolve();
    built.ws.fireConnect(true);
    await Promise.resolve();
    await Promise.resolve();

    // Block persists; the pin is still the original key. Only confirmReverify can adopt.
    expect(built.boot.getContacts().isBlocked("bob")).toBe(true);
    expect(built.boot.getContacts().get("bob")?.keyId).toBe(bob1.keyId);
  });
});

describe("LiveBootstrap — auto-refresh hygiene", () => {
  it("autoRefreshContacts is a no-op after lock (no roster, no callback, no throw)", async () => {
    const built = build([]);
    await Promise.resolve();
    built.boot.onLock();
    const changedBefore = built.contactsChanged();
    await expect(built.boot.autoRefreshContacts()).resolves.toBeUndefined();
    expect(built.contactsChanged()).toBe(changedBefore); // no UI notify while locked
  });

  it("onLock clears the calm refresh interval (no post-lock refresh)", async () => {
    const bob = toPublicBundle(generateIdentity("bob"));
    const built = build([]);
    await Promise.resolve();
    built.boot.onLock();
    built.api.setRoster([bob]);
    built.fireInterval(); // the interval cb was cleared -> intervalCb is null -> no-op
    await Promise.resolve();
    await Promise.resolve();
    // Nothing pinned (we are locked; getContacts would throw, so assert via a fresh call).
    expect(() => built.boot.getContacts()).toThrow();
  });

  it("a double onUnlocked without an intervening onLock self-heals (tears down the old session first)", async () => {
    const bob = toPublicBundle(generateIdentity("bob"));
    const built = build([]);
    await Promise.resolve();
    const firstWs = built.ws;

    // Re-unlock without a lock in between: the old socket must be closed + the new
    // session stands up cleanly (no stranded interval / coalesce flag / socket).
    built.boot.onUnlocked(owner);
    await Promise.resolve();
    expect(firstWs.closed).toBe(true);

    // The fresh session's auto-refresh still works (the coalesce flag did not strand).
    built.api.setRoster([bob]);
    await built.boot.autoRefreshContacts();
    expect(built.boot.getContacts().get("bob")?.keyId).toBe(bob.keyId);
  });

  it("makes no web-storage writes during auto-refresh", async () => {
    const bob = toPublicBundle(generateIdentity("bob"));
    const built = build([]);
    await Promise.resolve();
    built.api.setRoster([bob]);
    built.ws.fireConnect(true);
    await Promise.resolve();
    await Promise.resolve();
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });
});

// --------------------------------------------------------------------------- #
// RECONNECT BACKFILL — the live-receive reliability fix.                       #
//                                                                             #
// While the WS is down (the idle-drop churn, or any reconnect window) the relay
// never pushes us the messages a peer sent. So on every (re)connect the bootstrap
// must re-sync EVERY OPEN conversation via getMessages(since=lastSeq) and merge the
// gap. These tests drive the REAL LiveBootstrap + REAL MessagesStore (real crypto),
// faking only the transport: a controllable api that serves rows + a fake WS the test
// fires by hand.
// --------------------------------------------------------------------------- #

/** Build a real envelope from `sender` to `recipients` for conversation CONV. */
function buildEnvelope(
  sender: Identity,
  recipients: PublicBundle[],
  conv: string,
  opts: { seq: number; prevHash: string; body: string },
): { payload: MessagePayload; envelope: Envelope } {
  const senderBundle = toPublicBundle(sender);
  const recipientIds = recipients.map((r) => r.userId).sort();
  const recipientKeyIds = [...recipients]
    .sort((a, b) => a.userId.localeCompare(b.userId))
    .map((r) => r.keyId);
  const payload: MessagePayload = {
    v: 1,
    convId: conv,
    msgId: `m-${opts.seq}`,
    senderId: sender.userId,
    senderKeyId: senderBundle.keyId,
    recipientIds,
    recipientKeyIds,
    timestamp: 1_000 + opts.seq,
    seq: opts.seq,
    prevHash: opts.prevHash,
    body: opts.body,
    attachment: null,
    replyTo: null,
  };
  return { payload, envelope: encryptMessage(payload, sender, recipients) };
}

function rowFromEnvelope(env: Envelope): MessageRow {
  return {
    msgId: env.msgId,
    convId: env.convId,
    senderId: env.senderId,
    senderKeyId: env.senderKeyId,
    seq: env.seq,
    createdAt: 1_000 + env.seq,
    sealed: env.sealed,
    signature: env.signature,
    hasAttachment: false,
  };
}

/**
 * A fuller api fake: serves the contacts roster AND conversation messages (the slice
 * MessagesStore.sync() needs), so a cached store can backfill against it.
 */
function makeFullApi(roster: PublicBundle[]) {
  const rowsByConv = new Map<string, MessageRow[]>();
  let getCalls = 0;
  return {
    async contacts() {
      return { contacts: roster };
    },
    async getMessages(conv: string, since = 0) {
      getCalls++;
      const all = rowsByConv.get(conv) ?? [];
      return { messages: all.filter((r) => r.seq > since) };
    },
    async postMessage() {
      return { ok: true as const };
    },
    setRows(conv: string, rows: MessageRow[]) {
      rowsByConv.set(conv, rows);
    },
    getMessagesCalls: () => getCalls,
  };
}

describe("LiveBootstrap — reconnect backfill re-syncs open conversations", () => {
  let owner2: Identity;
  let bob: Identity;
  let bobBundle: PublicBundle;

  beforeEach(() => {
    owner2 = generateIdentity("alice");
    bob = generateIdentity("bob");
    bobBundle = toPublicBundle(bob);
  });

  async function buildBackfill(initialRows: MessageRow[] = []) {
    const api = makeFullApi([bobBundle]);
    const cid = convId("alice", "bob");
    if (initialRows.length) api.setRows(cid, initialRows);
    let ws: FakeWs;
    let renders = 0;
    const boot = new LiveBootstrap("http://x", "ws://x", () => renders++, {
      apiFactory: () => api as unknown as ApiClient,
      wsFactory: (_o, _a, handlers) => {
        ws = new FakeWs(handlers!) as unknown as FakeWs;
        return ws as unknown as WsClient;
      },
      setInterval: () => 1 as unknown as ReturnType<typeof setInterval>,
      clearInterval: () => {},
    });
    boot.onUnlocked(owner2);
    // Pin the initial roster (mirrors production: afterUnlock -> refreshContacts) so
    // the peer's bundle is available and open("bob") succeeds.
    await boot.getContacts().refresh();
    return { boot, api, cid, ws: ws!, renders: () => renders };
  }

  it("on reconnect, calls getMessages(since=lastSeq) for each open conversation and merges missed messages", async () => {
    const built = await buildBackfill();
    await Promise.resolve();

    // The owner OPENS the bob conversation (this caches a MessagesStore). It starts
    // empty (no history yet).
    const store = built.boot.conversationFactory().open("bob");
    expect(store.messages().length).toBe(0);

    // While the socket is "down", bob sends a message — it lands in the relay store
    // but was NEVER pushed to us (no live frame).
    const m1 = buildEnvelope(bob, [toPublicBundle(owner2), bobBundle], built.cid, {
      seq: 1,
      prevHash: "",
      body: "sent while you were disconnected",
    });
    built.api.setRows(built.cid, [rowFromEnvelope(m1.envelope)]);

    // The WS reconnects -> the bootstrap backfills every open conversation.
    built.ws.fireConnect(true);
    await built.boot.backfillOpenConversations(); // deterministically await the catch-up

    // The missed message is now in the OPEN conversation's store — no reload needed.
    expect(built.api.getMessagesCalls()).toBeGreaterThan(0);
    const bodies = store.messages().map((m) => m.body);
    expect(bodies).toContain("sent while you were disconnected");
  });

  it("backfill de-dupes: a message already held (also live-pushed) is not duplicated", async () => {
    const built = await buildBackfill();
    await Promise.resolve();
    const store = built.boot.conversationFactory().open("bob");

    const m1 = buildEnvelope(bob, [toPublicBundle(owner2), bobBundle], built.cid, {
      seq: 1,
      prevHash: "",
      body: "hello",
    });
    // It IS live-pushed first (the happy path), so the store already holds seq 1.
    store.receiveEnvelope(m1.envelope);
    expect(store.messages().length).toBe(1);

    // The same message is also in the relay store; a reconnect backfill must not
    // duplicate it.
    built.api.setRows(built.cid, [rowFromEnvelope(m1.envelope)]);
    await built.boot.backfillOpenConversations();

    expect(store.messages().length).toBe(1); // de-duped by msgId/seq
  });

  it("a message that arrived WHILE disconnected is caught on the next reconnect-backfill", async () => {
    const built = await buildBackfill();
    await Promise.resolve();
    const store = built.boot.conversationFactory().open("bob");

    const ownerBundle = toPublicBundle(owner2);
    const first = buildEnvelope(bob, [ownerBundle, bobBundle], built.cid, {
      seq: 1,
      prevHash: "",
      body: "before the drop",
    });
    store.receiveEnvelope(first.envelope);

    // The socket drops; bob sends seq 2 during the gap (never pushed to us).
    const { payloadHash } = await import("../../crypto/canonical");
    const second = buildEnvelope(bob, [ownerBundle, bobBundle], built.cid, {
      seq: 2,
      prevHash: payloadHash(first.payload),
      body: "during the gap",
    });
    built.api.setRows(built.cid, [
      rowFromEnvelope(first.envelope),
      rowFromEnvelope(second.envelope),
    ]);

    // Reconnect -> backfill catches the gap message.
    built.ws.fireConnect(true);
    await built.boot.backfillOpenConversations();

    const bodies = store.messages().map((m) => m.body);
    expect(bodies).toEqual(["before the drop", "during the gap"]);
  });

  it("a live onMessage renders immediately (no reload) for the OPEN conversation", async () => {
    const built = await buildBackfill();
    await Promise.resolve();
    const store = built.boot.conversationFactory().open("bob");
    const rendersBefore = built.renders();

    const ownerBundle = toPublicBundle(owner2);
    const m1 = buildEnvelope(bob, [ownerBundle, bobBundle], built.cid, {
      seq: 1,
      prevHash: "",
      body: "live!",
    });
    // The relay live-pushes the frame: it must render right away in the open store.
    built.ws.fireMessage(built.cid, m1.envelope);

    expect(store.messages().map((m) => m.body)).toContain("live!");
    expect(built.renders()).toBeGreaterThan(rendersBefore); // re-rendered, no reload
  });

  it("backfillOpenConversations is a no-op while locked (no throw)", async () => {
    const built = await buildBackfill();
    await Promise.resolve();
    built.boot.conversationFactory().open("bob");
    built.boot.onLock();
    await expect(built.boot.backfillOpenConversations()).resolves.toBeUndefined();
  });
});

// ---------------------------------------------------------------------------
// Typing indicator (ephemeral): inbound shows + auto-clears; outbound relays.
// ---------------------------------------------------------------------------
describe("LiveBootstrap — typing indicator (ephemeral, never stored)", () => {
  /** Build a LiveBootstrap with injectable timeouts so the auto-clear is deterministic. */
  function buildTyping() {
    const api = makeApi([]);
    let ws: FakeWs;
    let renders = 0;
    let timeoutCb: (() => void) | null = null;
    let cleared = false;
    const boot = new LiveBootstrap("http://x", "ws://x", () => renders++, {
      apiFactory: () => api as unknown as ApiClient,
      wsFactory: (_o, _a, handlers) => {
        ws = new FakeWs(handlers!) as unknown as FakeWs;
        return ws as unknown as WsClient;
      },
      setInterval: () => 1 as unknown as ReturnType<typeof setInterval>,
      clearInterval: () => {},
      setTimeout: (cb) => {
        timeoutCb = cb;
        return 7 as unknown as ReturnType<typeof setTimeout>;
      },
      clearTimeout: () => {
        cleared = true;
      },
    });
    boot.onUnlocked(owner);
    return {
      boot,
      ws: ws!,
      renders: () => renders,
      fireTimeout: () => timeoutCb?.(),
      cleared: () => cleared,
    };
  }

  it("an inbound typing frame for a conv shows the typist, then auto-clears", () => {
    const built = buildTyping();
    expect(built.boot.typingFor("bob")).toBe(false);

    built.ws.fireTyping(convId("alice", "bob"), "bob");
    expect(built.boot.typingFor("bob")).toBe(true); // bob is typing in alice|bob
    expect(built.renders()).toBeGreaterThan(0); // re-rendered to show it

    // The scheduled auto-clear fires (the typist paused, no further frame).
    built.fireTimeout();
    expect(built.boot.typingFor("bob")).toBe(false);
  });

  it("a typing frame for a NON-open conv does not corrupt another conv's state", () => {
    const built = buildTyping();
    // carol is typing in alice|carol; that must not make bob appear to be typing.
    built.ws.fireTyping(convId("alice", "carol"), "carol");
    expect(built.boot.typingFor("carol")).toBe(true);
    expect(built.boot.typingFor("bob")).toBe(false);
  });

  it("a typing frame from OURSELVES (echo / self conv) is ignored", () => {
    const built = buildTyping();
    // Defensive: a frame naming the owner as the typist is not shown (the server
    // never echoes to the sender, but the client must not show "you are typing").
    built.ws.fireTyping(convId("alice", "bob"), "alice");
    expect(built.boot.typingFor("bob")).toBe(false);
  });

  it("sendTyping relays through the ws client for the contact's conversation", () => {
    const built = buildTyping();
    built.boot.sendTyping("bob");
    expect(built.ws.typingSent).toEqual([convId("alice", "bob")]);
  });

  it("onLock drops all typing state (memory hygiene)", () => {
    const built = buildTyping();
    built.ws.fireTyping(convId("alice", "bob"), "bob");
    expect(built.boot.typingFor("bob")).toBe(true);
    built.boot.onLock();
    expect(built.boot.typingFor("bob")).toBe(false);
    expect(built.cleared()).toBe(true); // the pending auto-clear timeout was cancelled
  });

  it("sendTyping is a no-op while locked (no throw)", () => {
    const built = buildTyping();
    built.boot.onLock();
    expect(() => built.boot.sendTyping("bob")).not.toThrow();
  });
});

// ---------------------------------------------------------------------------
// In-tab notifications: fire an OS banner for a live inbound message, gated so it
// only nags when the user is not looking at that conversation, and never for your
// own echoed send. The notifier is injected (a spy) so these tests assert the GATING,
// not the browser Notification API (covered in ui/__tests__/notify.test.ts).
// ---------------------------------------------------------------------------
describe("LiveBootstrap — in-tab notifications on inbound messages", () => {
  let me2: Identity;
  let bob2: Identity;
  let bobBundle2: PublicBundle;

  beforeEach(() => {
    me2 = generateIdentity("alice");
    bob2 = generateIdentity("bob");
    bobBundle2 = toPublicBundle(bob2);
  });

  afterEach(() => {
    // Reset the visibility override so it does not leak into other tests/files.
    Object.defineProperty(document, "hidden", { value: false, configurable: true });
  });

  function setHidden(v: boolean): void {
    Object.defineProperty(document, "hidden", { value: v, configurable: true });
  }

  async function buildNotify(notify: (id: string) => void) {
    const api = makeFullApi([bobBundle2]);
    const cid = convId("alice", "bob");
    let ws: FakeWs;
    const boot = new LiveBootstrap("http://x", "ws://x", () => {}, {
      apiFactory: () => api as unknown as ApiClient,
      wsFactory: (_o, _a, handlers) => {
        ws = new FakeWs(handlers!) as unknown as FakeWs;
        return ws as unknown as WsClient;
      },
      setInterval: () => 1 as unknown as ReturnType<typeof setInterval>,
      clearInterval: () => {},
      notify,
    });
    boot.onUnlocked(me2);
    await boot.getContacts().refresh(); // pin bob so open() works
    boot.conversationFactory().open("bob"); // cache the store so onMessage decrypts
    return { boot, ws: ws!, cid };
  }

  function peerMsg(cid: string) {
    return buildEnvelope(bob2, [toPublicBundle(me2), bobBundle2], cid, {
      seq: 1,
      prevHash: "",
      body: "hi",
    });
  }

  it("fires a notification for an inbound message when the tab is hidden", async () => {
    const shown: string[] = [];
    const { ws, cid } = await buildNotify((id) => shown.push(id));
    setHidden(true);
    ws.fireMessage(cid, peerMsg(cid).envelope);
    expect(shown).toEqual(["bob"]);
  });

  it("does NOT notify for the conversation you are actively viewing (tab visible)", async () => {
    const shown: string[] = [];
    const { boot, ws, cid } = await buildNotify((id) => shown.push(id));
    setHidden(false);
    boot.setActiveConvId(cid);
    ws.fireMessage(cid, peerMsg(cid).envelope);
    expect(shown).toEqual([]);
  });

  it("DOES notify when the tab is visible but a DIFFERENT conversation is active", async () => {
    const shown: string[] = [];
    const { boot, ws, cid } = await buildNotify((id) => shown.push(id));
    setHidden(false);
    boot.setActiveConvId(convId("alice", "carol")); // viewing carol...
    ws.fireMessage(cid, peerMsg(cid).envelope); // ...message from bob
    expect(shown).toEqual(["bob"]);
  });

  it("does NOT notify for your own echoed send", async () => {
    const shown: string[] = [];
    const { ws, cid } = await buildNotify((id) => shown.push(id));
    setHidden(true);
    const own = buildEnvelope(me2, [toPublicBundle(me2), bobBundle2], cid, {
      seq: 1,
      prevHash: "",
      body: "my own message",
    });
    ws.fireMessage(cid, own.envelope);
    expect(shown).toEqual([]);
  });

  it("clears the active conversation on lock (no throw)", async () => {
    const { boot } = await buildNotify(() => {});
    boot.setActiveConvId(convId("alice", "bob"));
    boot.onLock();
    expect(() => boot.setActiveConvId(null)).not.toThrow();
  });
});
