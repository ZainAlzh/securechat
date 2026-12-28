// src/store/live_bootstrap.ts
//
// LiveBootstrap — the post-unlock backend wiring (ApiClient / WsClient / the
// contacts + per-conversation message stores). Extracted from main.ts so it is
// unit-testable in isolation (main.ts is the DOM entry point and self-invokes).
//
// Everything here is built ONLY after we hold the unlocked Identity and is dropped
// on lock. NOTHING is persisted — all key/plaintext state stays MEMORY-ONLY (spec
// C1/M5); this module makes ZERO web-storage writes.
//
// LATE-PEER AUTO-REFRESH (the gap this module closes):
//   Contacts + their pinned bundles are fetched once at unlock. If a peer publishes
//   their identity AFTER you log in, you never hold their pinned bundle, so their
//   conversation can't be opened and a live frame from them can't be decrypted, until
//   you reload. LiveBootstrap now re-fetches /contacts (which FIRST-PINS any newly
//   available peer via ContactsStore.refresh) on three lightweight triggers:
//     * on every WS (re)connect (onConnectionChange(true)),
//     * on a calm interval while unlocked (no tight poll),
//     * when a pushed frame references an allowed contact we have not pinned yet.
//   SAFETY: ContactsStore.refresh() is the SOLE pin authority — it FIRST-PINS unknown
//   peers (TOFU) but a CHANGED key for an already-pinned contact stays BLOCKED and is
//   NEVER auto-adopted (spec C3/H4). This module only CALLS refresh() + re-renders; it
//   adds no path that swaps a pinned key. After a refresh we notify the UI so a newly
//   pinned peer becomes openable and a live message from them decrypts without a reload.
import { ApiClient } from "../api/client";
import { WsClient } from "../api/ws";
import { ContactsStore } from "./contacts";
import { MessagesStore } from "./messages";
import { toPublicBundle } from "../crypto/identity";
import { showMessageNotification } from "../ui/notify";
import type { SessionBackend } from "./session";
import type { ConversationFactory } from "../ui/app";
import type { Identity, MessagePayload, PublicBundle, WrappedKeys } from "../crypto/types";

/** Inert placeholders used only while LOCKED (the login screen never calls them). */
const INERT_CONTACTS = {
  list: () => [],
  blockedContacts: () => [],
  isBlocked: () => false,
  safetyNumber: () => "",
  pendingSafetyNumber: () => "",
  confirmReverify: () => {},
  refresh: async () => {},
  get: () => undefined,
};
const INERT_BLOB_CLIENT = {
  uploadBlob: async () => {
    throw new Error("locked");
  },
  fetchBlob: async () => {
    throw new Error("locked");
  },
};

/**
 * Derive the canonical 1:1 conversation id from two userIds (`[a, b].sort().join("|")`),
 * matching the server's `derive_conversations(identity_map)` allowlist.
 */
export function convId(a: string, b: string): string {
  return [a, b].sort().join("|");
}

/**
 * Resolve the OTHER party's userId from a 1:1 convId given our own userId. Returns
 * undefined if the convId does not name us (defensive — a frame for a conversation we
 * are not a member of). Used by the late-peer auto-refresh trigger to decide whether a
 * pushed frame references a peer we have not pinned yet.
 */
export function peerFromConvId(cid: string, meId: string): string | undefined {
  const parts = cid.split("|");
  if (parts.length !== 2) return undefined;
  const [a, b] = parts;
  if (a === meId) return b;
  if (b === meId) return a;
  return undefined;
}

export interface LiveBootstrapOptions {
  /**
   * Interval (ms) between calm contact re-fetches while unlocked, to pick up a peer
   * who publishes their identity after we logged in. NOT a tight poll — defaults to a
   * relaxed cadence. The interval is cleared on lock.
   */
  refreshIntervalMs?: number;
  /**
   * Interval (ms) for the HTTP polling FALLBACK used when the live WebSocket cannot
   * connect (e.g. behind a Tailscale userspace / HTTP proxy that forwards plain HTTP but
   * not WebSocket upgrades). While the socket is DOWN, the chat fetches new messages +
   * roster over plain HTTP at this cadence so it still works (a few seconds' delay).
   * Skipped entirely while the socket is up. Defaults to a calm few-seconds cadence.
   */
  pollIntervalMs?: number;
  /** Injectable timers (tests drive these deterministically). */
  setInterval?: (cb: () => void, ms: number) => ReturnType<typeof setInterval>;
  clearInterval?: (h: ReturnType<typeof setInterval>) => void;
  /** Injectable one-shot timers for the typing-indicator auto-clear (tests drive these). */
  setTimeout?: (cb: () => void, ms: number) => ReturnType<typeof setTimeout>;
  clearTimeout?: (h: ReturnType<typeof setTimeout>) => void;
  /** How long an inbound typing indicator stays visible with no further frame (ms). */
  typingClearMs?: number;
  /**
   * Injectable backend factories (tests supply fakes; production uses the real
   * ApiClient / WsClient). The defaults build the real clients bound to the unlocked
   * identity. Kept narrow + optional so production wiring is unchanged.
   */
  apiFactory?: (baseUrl: string, identity: Identity) => ApiClient;
  wsFactory?: (
    wsOrigin: string,
    api: ApiClient,
    handlers: ConstructorParameters<typeof WsClient>[2],
  ) => WsClient;
  /**
   * Injectable in-tab notifier (tests supply a spy; production uses the real
   * Notification-API wrapper). Called with the message sender's userId when a live
   * inbound message should raise an OS banner. Defaults to `showMessageNotification`,
   * which itself no-ops unless the browser is a secure context with permission granted.
   */
  notify?: (senderId: string) => void;
}

/**
 * Live bootstrap: holds the post-unlock backend objects (ApiClient / WsClient /
 * stores). Everything here is built ONLY after we hold the unlocked Identity and is
 * dropped on lock. Nothing is persisted.
 */
export class LiveBootstrap {
  private api: ApiClient | null = null;
  private ws: WsClient | null = null;
  private contacts: ContactsStore | null = null;
  private mePublic: PublicBundle | null = null;
  private identity: Identity | null = null;
  private readonly convCache = new Map<string, MessagesStore>();
  /** Memory-only presence + connection state, surfaced to the UI. */
  presence: Record<string, boolean> = {};
  connected = false;
  /**
   * Memory-only typing state: convId -> the userId currently typing in it. Ephemeral —
   * NEVER persisted, carries NO message content, cleared on lock and auto-expired on a
   * short timeout if no further typing frame arrives (the typist paused).
   */
  private typingByConv: Record<string, string> = {};
  /** Per-conv auto-clear timer handles, so a fresh frame resets the countdown. */
  private typingTimers = new Map<string, ReturnType<typeof setTimeout>>();

  /** The calm auto-refresh interval handle (active only while unlocked). */
  private refreshTimer: ReturnType<typeof setInterval> | null = null;
  /** The HTTP polling-fallback interval handle (active while unlocked; only fetches when the WS is down). */
  private pollTimer: ReturnType<typeof setInterval> | null = null;
  /** Whether the last HTTP round-trip reached the server (drives the live/polling/offline status). */
  private pollReachable = true;
  /** True while a contacts refresh is in flight, so overlapping triggers coalesce. */
  private refreshing = false;
  /**
   * The UI-registered "contacts changed" callback (mirrors session.setAutoLockHandler).
   * Called after an auto-refresh so the App re-syncs its roster + active conversation
   * and a newly pinned peer becomes openable without a reload. Null while none is set.
   */
  private onContactsChanged: (() => void) | null = null;

  private readonly refreshIntervalMs: number;
  private readonly pollIntervalMs: number;
  private readonly setIntervalFn: (cb: () => void, ms: number) => ReturnType<typeof setInterval>;
  private readonly clearIntervalFn: (h: ReturnType<typeof setInterval>) => void;
  private readonly setTimeoutFn: (cb: () => void, ms: number) => ReturnType<typeof setTimeout>;
  private readonly clearTimeoutFn: (h: ReturnType<typeof setTimeout>) => void;
  private readonly typingClearMs: number;
  private readonly apiFactory: (baseUrl: string, identity: Identity) => ApiClient;
  private readonly wsFactory: (
    wsOrigin: string,
    api: ApiClient,
    handlers: ConstructorParameters<typeof WsClient>[2],
  ) => WsClient;
  private readonly notify: (senderId: string) => void;
  /**
   * The conversation currently ON SCREEN (null when none is visible, e.g. the mobile
   * list view). Set by the App via setActiveConvId. Used to suppress a notification for
   * a message in the conversation the user is actively looking at.
   */
  private activeConvId: string | null = null;

  constructor(
    private readonly baseUrl: string,
    private readonly wsOrigin: string,
    private readonly rerender: () => void,
    opts: LiveBootstrapOptions = {},
  ) {
    this.refreshIntervalMs = opts.refreshIntervalMs ?? 20_000;
    this.pollIntervalMs = opts.pollIntervalMs ?? 1_500;
    this.setIntervalFn = opts.setInterval ?? ((cb, ms) => setInterval(cb, ms));
    this.clearIntervalFn = opts.clearInterval ?? ((h) => clearInterval(h));
    this.setTimeoutFn = opts.setTimeout ?? ((cb, ms) => setTimeout(cb, ms));
    this.clearTimeoutFn = opts.clearTimeout ?? ((h) => clearTimeout(h));
    this.typingClearMs = opts.typingClearMs ?? 5_000;
    this.apiFactory = opts.apiFactory ?? ((baseUrl, identity) => new ApiClient(baseUrl, identity));
    this.wsFactory =
      opts.wsFactory ?? ((wsOrigin, api, handlers) => new WsClient(wsOrigin, api, handlers));
    this.notify = opts.notify ?? showMessageNotification;
  }

  /**
   * Set the conversation currently ON SCREEN (or null when none is visible — e.g. the
   * mobile list view, or after lock). Drives notification suppression: a live message
   * for the visible conversation does not raise a banner. Mirrors the
   * setContactsChangedHandler registration the App already drives.
   */
  setActiveConvId(cid: string | null): void {
    this.activeConvId = cid;
  }

  /** True iff the document is currently hidden (tab backgrounded). False outside a DOM. */
  private isHidden(): boolean {
    return typeof document !== "undefined" && document.hidden === true;
  }

  /** The live ApiClient (built on first use), reused so the auth/session id is cached. */
  private buildApi(identity: Identity): ApiClient {
    if (this.api === null) this.api = this.apiFactory(this.baseUrl, identity);
    return this.api;
  }

  /**
   * The SessionBackend the session store needs (authenticate + identityInit). Adapts
   * the ApiClient's `{ok:true}` return to the store's `Promise<void>` contract.
   */
  buildBackend(identity: Identity): SessionBackend {
    const api = this.buildApi(identity);
    return {
      authenticate: () => api.authenticate(),
      identityInit: async (bundle, wrapped) => {
        await api.identityInit(bundle, wrapped);
      },
    };
  }

  /**
   * Register (or clear with null) the callback the host runs AFTER an auto-refresh
   * pins new peers, so the UI re-syncs its roster + active conversation. Mirrors the
   * session store's setAutoLockHandler registration; the App wires this in a lifecycle
   * effect. Idempotent.
   */
  setContactsChangedHandler(handler: (() => void) | null): void {
    this.onContactsChanged = handler;
  }

  /** After unlock: stand up contacts + the live socket + the calm refresh interval. */
  onUnlocked(identity: Identity): void {
    // Belt-and-suspenders: if a previous session is somehow still live (a double
    // onUnlocked without an intervening onLock — the UI funnels every lock through
    // hardLock so this should not happen), tear it down first. This guarantees the
    // coalesce flag, interval, socket, and stores never strand across sessions, so the
    // local invariants hold regardless of caller discipline.
    if (this.contacts !== null || this.ws !== null || this.refreshTimer !== null) {
      this.onLock();
    }
    this.identity = identity;
    this.mePublic = toPublicBundle(identity);
    const api = this.buildApi(identity);
    this.contacts = new ContactsStore(this.mePublic, api);
    this.ws = this.wsFactory(this.wsOrigin, api, {
      onPresence: (p) => {
        if (p.userId) {
          this.presence = { ...this.presence, [p.userId]: p.online };
          this.rerender();
        }
      },
      onConnectionChange: (c) => {
        this.connected = c;
        this.rerender();
        if (c) {
          // On a (re)connect, re-fetch contacts: a peer who published their identity
          // while we were logged in (or disconnected) becomes pinned + openable. SAFE:
          // refresh() only first-pins unknown peers; a changed key stays blocked.
          void this.autoRefreshContacts();
          // CRITICAL (live-receive reliability): the socket was DOWN for the whole gap
          // (the ~20-60s churn, or any reconnect), so any message the peer sent during
          // that window was NEVER pushed to us. Re-sync EVERY open conversation from the
          // last seq we hold, so a reconnect catches up instead of forcing a manual
          // reload. MessagesStore.sync() de-dupes by msgId/seq and re-verifies the
          // chain, so re-running it is idempotent and safe.
          void this.backfillOpenConversations();
        }
      },
      onMessage: (cid, envelope) => {
        const store = this.convCache.get(cid);
        if (!store) {
          // No cached store for this conversation. If the frame names a peer we have
          // not pinned yet (a late publisher), auto-refresh so they become openable +
          // their history (incl. this frame) decrypts on open — no reload needed.
          this.maybeRefreshForUnknownPeer(cid);
          return;
        }
        let payload: MessagePayload | null = null;
        try {
          payload = store.receiveEnvelope(envelope);
        } catch {
          /* a forged/forked frame throws + latches the store's chain error */
        }
        // In-tab OS notification: only for a REAL decrypted message that is not our own
        // echoed send, and only when we are not actively looking at it (tab hidden OR a
        // different conversation is on screen). The notifier itself no-ops unless the
        // browser is a secure context with permission granted (sender-only, no body).
        if (
          payload !== null &&
          this.identity !== null &&
          payload.senderId !== this.identity.userId &&
          (this.isHidden() || cid !== this.activeConvId)
        ) {
          this.notify(payload.senderId);
        }
        this.rerender();
      },
      onTyping: (t) => this.onTypingFrame(t.convId, t.userId),
    });
    void this.ws.connect().catch(() => {
      /* the ws client self-heals via its own reconnect loop */
    });
    // Calm interval (NOT a tight poll) to pick up a peer who publishes while we sit
    // idle + connected (no reconnect, no inbound frame). Cleared on lock.
    this.refreshTimer = this.setIntervalFn(() => {
      void this.autoRefreshContacts();
    }, this.refreshIntervalMs);
    // HTTP polling FALLBACK: when the WebSocket cannot connect (e.g. through a Tailscale
    // userspace / HTTP proxy that forwards plain HTTP but drops WebSocket upgrades), fetch
    // new messages + roster over HTTP on this cadence so the chat still works. A no-op
    // while the socket is up (pollTick returns early when connected). Cleared on lock.
    this.pollTimer = this.setIntervalFn(() => {
      void this.pollTick();
    }, this.pollIntervalMs);
  }

  /**
   * Re-fetch /contacts and FIRST-PIN any newly available peer, then notify the UI so
   * the new peer is openable + a live message from them decrypts without a reload.
   *
   * SAFETY (spec C3/H4): the pin decision lives ENTIRELY in ContactsStore.refresh() —
   * it first-pins an unknown peer (TOFU) but a CHANGED key for an already-pinned
   * contact is recorded as a pending change and stays BLOCKED; it is NEVER auto-adopted
   * here. This method only triggers refresh() + re-render; it can neither swap a pinned
   * key nor clear a block (only the user-gated confirmReverify does that).
   *
   * Coalesces overlapping triggers (the `refreshing` guard) and is a no-op while
   * locked. A network failure is swallowed (the next trigger retries).
   */
  async autoRefreshContacts(): Promise<void> {
    const contacts = this.contacts;
    if (contacts === null) return; // locked / torn down — nothing to refresh
    if (this.refreshing) return; // a refresh is already in flight; coalesce
    this.refreshing = true;
    try {
      await contacts.refresh();
      this.pollReachable = true; // a successful round-trip => the server is reachable
    } catch {
      this.pollReachable = false; // unreachable => the UI shows "offline", not "polling"
      return; // transient — a later trigger retries; never throws into a caller
    } finally {
      // Only release the coalesce flag if WE still own the current session. If a lock
      // (which resets refreshing) — or a lock + re-unlock that started its own refresh —
      // raced our await, clearing the flag here would under-coalesce the newer session.
      // Clearing only when we are still the live store keeps the guard tidy; trust never
      // depended on it (refresh() is fail-closed regardless).
      if (this.contacts === contacts) this.refreshing = false;
    }
    // Still unlocked AND the SAME store we refreshed? (a lock — or a lock + re-unlock —
    // could have raced the await, swapping in a fresh ContactsStore). Notify only when
    // the store we just refreshed is still the live one, so a late-finishing refresh of
    // a torn-down store never drives a spurious re-sync of a newer session. If so,
    // re-sync the roster + active conversation against the now-current pins.
    if (this.contacts !== null && this.contacts === contacts) {
      this.onContactsChanged?.();
      this.rerender();
    }
  }

  /**
   * Re-sync EVERY open (cached) conversation from the last seq we hold, then re-render.
   *
   * This is the reconnect catch-up that makes live receiving RELIABLE: while the WS was
   * down (the idle-drop churn, or any reconnect window) the relay never pushed us the
   * messages the peer sent, so without this the user must manually reload to see them.
   * On every (re)connect we walk the per-conversation store cache and call
   * `MessagesStore.sync()` — a GET /conversations/{id}/messages?since=<lastSeq> that
   * merges + de-dupes (by msgId/seq) and re-verifies the hash chain. It is idempotent
   * (a message already held is dropped by the de-dupe), so re-running it after every
   * reconnect only ever fills gaps; it never duplicates or reorders.
   *
   * Per-store errors are swallowed (a transient network failure, or a store that has a
   * recoverable chain gap which a later sync heals) so one conversation can never block
   * the others; the next reconnect / interval retries. A single re-render at the end
   * reflects any messages that arrived during the gap. A no-op while locked (no cache).
   */
  async backfillOpenConversations(): Promise<void> {
    if (this.identity === null) return; // locked / torn down — nothing to backfill
    // Snapshot the cached stores so a concurrent open()/rekey mutating the cache mid-
    // backfill cannot disturb the iteration.
    const stores = [...this.convCache.values()];
    if (stores.length === 0) return;
    let any = false;
    for (const store of stores) {
      try {
        await store.sync();
        any = true;
      } catch {
        // A transient fetch failure or a recoverable chain gap — swallow so the other
        // conversations still sync; the next reconnect / calm interval retries. The
        // store latches its own loud error for a real FORK (provable tamper).
      }
    }
    // Re-render once so any caught-up messages render in the OPEN conversation without a
    // reload. Guard on still being unlocked (a lock could have raced the awaits).
    if (any && this.identity !== null) this.rerender();
  }

  /**
   * HTTP polling-fallback tick (runs on a timer while unlocked). When the live WebSocket
   * is UP this does NOTHING — the socket pushes updates. When the socket is DOWN (e.g.
   * behind a proxy that forwards plain HTTP but not WebSocket upgrades) it fetches the
   * roster + new messages for every open conversation over HTTP, so the chat keeps
   * working with a small delay instead of being stuck "reconnecting". Both fetches
   * swallow their own errors; `autoRefreshContacts` updates the reachability flag that
   * drives the polling-vs-offline status. A no-op while locked.
   */
  private async pollTick(): Promise<void> {
    if (this.identity === null) return; // locked / torn down
    if (this.connected) return; // the socket is live — it handles updates; no HTTP poll
    await this.autoRefreshContacts(); // roster + reachability + UI notify (coalesced)
    await this.backfillOpenConversations(); // new messages for every open conversation
  }

  /**
   * Connection status for the UI. "live" = the WebSocket is connected (instant push);
   * "polling" = the socket is down but HTTP still reaches the server, so messages flow on
   * the poll cadence (a few seconds' delay); "offline" = the last HTTP round-trip failed.
   * The UI shows "Connected" for live + polling, and "Reconnecting…" only for offline.
   */
  liveStatus(): "live" | "polling" | "offline" {
    if (this.connected) return "live";
    return this.pollReachable ? "polling" : "offline";
  }

  /**
   * A pushed frame arrived for a conversation we have no cached store for. If it names
   * a peer we have NOT pinned yet, refresh contacts so they become openable (the frame
   * itself is fetched + decrypted on open()/sync()). A no-op when the peer is already
   * pinned (the user just has not opened the conversation), unknown to us (not our DM),
   * or we are locked — so this never floods refreshes for already-known peers.
   */
  private maybeRefreshForUnknownPeer(cid: string): void {
    if (this.identity === null || this.contacts === null) return;
    const peer = peerFromConvId(cid, this.identity.userId);
    if (peer === undefined) return; // not one of our 1:1 conversations
    if (this.contacts.get(peer) !== undefined) return; // already pinned — nothing new
    void this.autoRefreshContacts();
  }

  /**
   * Handle an inbound ephemeral typing frame: the OTHER party (`userId`) is composing in
   * `convId`. Records it (memory-only), schedules a short auto-clear (reset on each fresh
   * frame), and re-renders so the UI shows "<name> is typing…". Ignores a frame naming
   * OURSELVES (defensive — the server never echoes to the sender) or one for a conv that
   * does not name us. Never persists anything.
   */
  private onTypingFrame(convId: string, userId: string): void {
    if (this.identity === null) return; // locked / torn down
    if (userId === this.identity.userId) return; // never show "you are typing"
    // Only act on a conversation we are a member of (defensive).
    if (peerFromConvId(convId, this.identity.userId) === undefined) return;
    this.typingByConv = { ...this.typingByConv, [convId]: userId };
    // Reset the auto-clear countdown: a fresh frame means they are still typing.
    const existing = this.typingTimers.get(convId);
    if (existing !== undefined) this.clearTimeoutFn(existing);
    const handle = this.setTimeoutFn(() => {
      this.typingTimers.delete(convId);
      const { [convId]: _drop, ...rest } = this.typingByConv;
      this.typingByConv = rest;
      this.rerender();
    }, this.typingClearMs);
    this.typingTimers.set(convId, handle);
    this.rerender();
  }

  /**
   * True iff the OTHER party in our 1:1 conversation with `contactId` is currently typing.
   * Read by the UI under the open conversation. A no-op (false) while locked.
   */
  typingFor(contactId: string): boolean {
    if (this.identity === null) return false;
    const cid = convId(this.identity.userId, contactId);
    return this.typingByConv[cid] !== undefined;
  }

  /**
   * Send an ephemeral "I am typing" signal for the conversation with `contactId`. The
   * WsClient debounces it (at most one frame per window) and the server relays it to the
   * OTHER member only. Carries NO message content. A no-op while locked / not connected.
   */
  sendTyping(contactId: string): void {
    if (this.identity === null || this.ws === null) return;
    this.ws.sendTyping(convId(this.identity.userId, contactId));
  }

  /** Drop all in-memory typing state + cancel its pending auto-clear timers. */
  private clearTyping(): void {
    for (const handle of this.typingTimers.values()) this.clearTimeoutFn(handle);
    this.typingTimers.clear();
    this.typingByConv = {};
  }

  /** On lock/logout: tear down the socket + drop all backend refs (memory hygiene). */
  onLock(): void {
    if (this.refreshTimer !== null) {
      this.clearIntervalFn(this.refreshTimer);
      this.refreshTimer = null;
    }
    if (this.pollTimer !== null) {
      this.clearIntervalFn(this.pollTimer);
      this.pollTimer = null;
    }
    this.pollReachable = true;
    this.refreshing = false;
    this.clearTyping();
    this.ws?.close();
    this.ws = null;
    this.api = null;
    this.contacts = null;
    this.identity = null;
    this.mePublic = null;
    this.convCache.clear();
    this.presence = {};
    this.connected = false;
    this.activeConvId = null;
  }

  getContacts(): ContactsStore {
    if (!this.contacts) throw new Error("contacts not ready (locked)");
    return this.contacts;
  }

  /**
   * The contacts store if unlocked, else an INERT stub. `buildDeps` runs every render
   * (incl. while locked, when the login screen never touches contacts), so we must not
   * throw here — the locked App reveals nothing and calls none of these methods.
   */
  getContactsSafe(): ContactsStore {
    return this.contacts ?? (INERT_CONTACTS as unknown as ContactsStore);
  }

  /**
   * A STABLE proxy whose every method delegates to the CURRENT live contacts store
   * (or the inert stub while locked), resolved at CALL time.
   *
   * Why this exists (bug fix): the App captures `deps` per render, and its login
   * handlers (`afterUnlock` -> `syncContacts`) run with the deps captured at the
   * LOCKED render — where `contacts` was the inert stub. `onUnlocked` builds the real
   * store mid-handler, so a directly-captured `getContactsSafe()` reference stays
   * inert and `syncContacts()` reads an empty roster right after the first-login /
   * returning-login refresh. Delegating through this stable proxy means the
   * stale-captured reference always reads the live store, so the roster appears
   * immediately after unlock. The proxy holds no state and forwards every property,
   * so it is behavior-identical to handing over the live store directly.
   */
  contactsProxy(): ContactsStore {
    const self = this;
    return new Proxy({} as ContactsStore, {
      get(_t, prop) {
        const live = self.getContactsSafe() as unknown as Record<PropertyKey, unknown>;
        const value = live[prop];
        return typeof value === "function" ? (value as Function).bind(live) : value;
      },
    });
  }

  /** The blob client (the ApiClient) if unlocked, else an inert stub. */
  blobClientSafe() {
    return this.api ?? INERT_BLOB_CLIENT;
  }

  /**
   * Returning/roaming login: obtain THIS user's passphrase-wrapped private-keys blob
   * BEFORE we can authenticate, via the PRE-AUTH bootstrap route (GET
   * /identity/bootstrap). This closes the chicken-and-egg the session store
   * documents: the signing key needed to answer the challenge lives INSIDE this blob,
   * so the authed `getWrapped()` cannot serve the first returning login.
   *
   * The server resolves the user from the tailnet source IP and returns only that
   * user's own blob (useless without the passphrase). We never persist it; it flows
   * straight into `session.unlock(...)` which unwraps in memory only. Throws if the
   * resolving user has no identity yet (callers should have shown first-login from
   * the bootstrap probe `initialized:false` — this is a defensive guard).
   */
  async fetchWrapped(): Promise<WrappedKeys> {
    const res = await ApiClient.bootstrapWrapped(this.baseUrl);
    if (!res.initialized) {
      // No identity for this resolved user — this is a first-login state, not a
      // returning login. The boot probe should have routed here already; fail closed.
      throw new Error("no wrapped identity to unlock (first login expected)");
    }
    // Strip the discriminant so the result is exactly a WrappedKeys.
    const { initialized: _initialized, ...wrapped } = res;
    return wrapped;
  }

  /** The conversation factory the UI uses to bind a MessagesStore per contact. */
  conversationFactory(): ConversationFactory {
    // Per-keyId sender/recipient resolver (key epochs / spec C3): a message signed or
    // addressed under a contact's now-ROTATED key still resolves under the key that
    // actually applied, because the contacts store retains every confirmed key. `me`'s
    // own (unchanged) bundle is resolved directly. Returns undefined => fail closed.
    const bundleFor = (userId: string, keyId: string): PublicBundle | undefined => {
      if (this.mePublic && userId === this.mePublic.userId) {
        return this.mePublic.keyId === keyId ? this.mePublic : undefined;
      }
      return this.contacts?.bundleForKeyId(userId, keyId);
    };
    return {
      convIdFor: (contactId: string) => convId(this.identity!.userId, contactId),
      // F-HIGH-1 / spec C3: drop the cached store after a key re-verify so the next
      // open() rebuilds against the CURRENT pinned bundle (the cache captured the OLD
      // peer bundle once). A no-op when nothing is cached or we are locked.
      invalidate: (contactId: string) => {
        if (this.identity === null) return;
        this.convCache.delete(convId(this.identity.userId, contactId));
      },
      // Key-epoch rekey (the bug fix): after the owner confirms a contact's NEW key,
      // update the CACHED store IN PLACE so it keeps its committed history + seq
      // high-water (the chain continues; it is never reset to seq 1) while NEW sends
      // address the contact's CURRENT bundle. Old messages stay verifiable via the
      // per-keyId resolver. Returns the updated store (or null if none was cached / we
      // are locked) so the UI can refresh from it.
      rekey: (contactId: string): MessagesStore | null => {
        if (this.identity === null) return null;
        const cid = convId(this.identity.userId, contactId);
        const store = this.convCache.get(cid);
        if (!store) return null;
        const peer = this.getContacts().get(contactId);
        if (!peer || !this.mePublic) return null;
        store.updateContactKey({
          recipients: [this.mePublic, peer],
          senderPinned: { [this.mePublic.userId]: this.mePublic, [peer.userId]: peer },
        });
        return store;
      },
      open: (contactId: string): MessagesStore => {
        const cid = convId(this.identity!.userId, contactId);
        const cached = this.convCache.get(cid);
        if (cached) return cached;
        const peer = this.getContacts().get(contactId);
        if (!peer || !this.mePublic || !this.identity || !this.api) {
          throw new Error(`cannot open conversation with unknown contact "${contactId}"`);
        }
        const store = new MessagesStore({
          me: this.identity,
          convId: cid,
          recipients: [this.mePublic, peer],
          senderPinned: { [this.mePublic.userId]: this.mePublic, [peer.userId]: peer },
          backend: this.api,
          senderBundleFor: bundleFor,
          // Authoritative send-time block (spec C3/H4): refuse a send the instant the
          // contacts store reports this peer blocked (identity changed / unverified), so
          // a programmatic send can't bypass the greyed-out UI button — nothing leaves
          // the device. Evaluated live on each send (the contacts store is the source of
          // truth), so a re-verify that clears the block re-enables sending without a
          // store rebuild. FAILS CLOSED: if the contacts store is gone (e.g. locked /
          // torn down, contacts === null) there is no roster to confirm trust against, so
          // we refuse rather than fall open.
          recipientGuard: () => this.contacts !== null && !this.contacts.isBlocked(contactId),
        });
        this.convCache.set(cid, store);
        return store;
      },
    };
  }
}
