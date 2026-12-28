// src/ui/app.ts
//
// Task 3.6 — the "Cool Mist" UI. Wires the Phase 3 client stores
// (session / contacts / messages) into a polished, production-grade Preact
// interface. Pure Preact + htm; the stores are INJECTED via AppDeps so the whole
// tree is unit-testable with mocked api client / ws (mirrors the 3.1-3.5 tests).
//
// SECURITY (spec C1/H6/M5/M6 — a violation defeats the app):
//   * ALL user/message text is rendered with Preact text children only. We use NONE
//     of the HTML-injection sinks (raw-HTML props, dom string-writers, dynamic code
//     eval) anywhere — Preact escapes text children, so a `<script>`-ish body renders
//     as inert text. The B13 source-scan test asserts the absence mechanically.
//   * Unwrapped keys + decrypted plaintext/images are MEMORY-ONLY. This module makes
//     ZERO web-storage / IndexedDB / cookie writes. On lock/logout AND on pagehide /
//     stale pageshow (BFCache) we clear all in-memory view state and REVOKE every
//     image object URL (image module's revoke()).
//   * Images render only via object URLs from the image module's raster allowlist.
//   * Locked state reveals NOTHING (no contacts, no messages).
import { html } from "htm/preact";
import { useEffect, useReducer, useRef, useState } from "preact/hooks";
import type { ComponentChildren } from "preact";

import type { SessionStore, FirstLoginHandle } from "../store/session";
import type { ContactsStore } from "../store/contacts";
import type { MessagesStore } from "../store/messages";
import type {
  Identity,
  PublicBundle,
  MessagePayload,
  AttachmentRef,
} from "../crypto/types";
import {
  loadImageAttachment,
  prepareImageAttachment,
  RASTER_MIME_ALLOWLIST,
  type ImageBlobClient,
  type LoadedImage,
  type DownscaleResult,
} from "../media/image";
import { validatePasswordStrength } from "../crypto/password_policy";
import {
  notificationsAvailable,
  notificationPermission,
  requestNotificationPermission,
} from "./notify";

// ---------------------------------------------------------------------------
// Dependency surface — everything the UI needs, injected so tests can mock it.
// ---------------------------------------------------------------------------

/** A presence snapshot the shell keeps in memory (cleared on lock). */
export type PresenceMap = Readonly<Record<string, boolean>>;

/** Factory the shell calls to bind a MessagesStore to a chosen contact. */
export interface ConversationFactory {
  /** Build (or return) the MessagesStore for a 1:1 conversation with `contactId`. */
  open(contactId: string): MessagesStore;
  /** The conversation id (e.g. "alice|bob") for a contact — used by the image pipeline. */
  convIdFor(contactId: string): string;
  /**
   * Drop any CACHED conversation store for `contactId` so the next `open()` rebuilds
   * it against the CURRENT pinned bundle (F-HIGH-1 / spec C3). Called after a confirmed
   * key re-verify: the cached store captured the OLD bundle once, so without this, new
   * sends would keep encrypting to the stale key. A no-op if nothing is cached.
   */
  invalidate(contactId: string): void;
  /**
   * Key-epoch rekey after a confirmed re-verify (the correctness fix, spec C3): update the
   * CACHED conversation store IN PLACE so it KEEPS its committed history + seq high-water
   * (the per-conversation chain continues — it is never reset to seq 1) while NEW sends
   * address the contact's CURRENT bundle and old messages stay verifiable under the key
   * that signed them. Returns the updated store, or null if none was cached (then the UI
   * falls back to a fresh open() + re-sync, which preserves history via the per-keyId
   * sender lookup and the retained committed window). OPTIONAL so existing test doubles
   * that predate the fix still type-check; absent => fall back to invalidate()+open().
   */
  rekey?(contactId: string): MessagesStore | null;
}

/**
 * The narrow slice of the device-bound quick-unlock store (store/device_unlock.ts) the
 * UI drives. Kept as an interface so App tests can inject an in-memory fake without
 * IndexedDB/WebCrypto, exactly as the other stores are injected. OPTIONAL on AppDeps: if
 * absent (older test doubles, or an unsupported browser) the App behaves EXACTLY as
 * before — passphrase-only, memory-only keys, no quick-unlock UI.
 *
 * SECURITY: every method here reads/writes only the at-rest CIPHERTEXTS + the
 * non-extractable device key (see device_unlock.ts). The App never persists the Identity
 * itself; it hands it to these methods which seal it under the device key.
 */
export interface QuickUnlockFacade {
  /** Does this browser support the feature (IndexedDB + WebCrypto)? */
  isSupported(): boolean;
  /** Is there a password-gated quick-unlock record on this device? */
  hasQuickUnlock(): Promise<boolean>;
  /** Auto-resume the Identity from the active-session record (null if expired/absent). */
  tryResumeActiveSession(): Promise<Identity | null>;
  /** Set up quick-unlock for this device (creates the device key + both blobs). */
  setupQuickUnlock(identity: Identity, customPassword: string): Promise<void>;
  /** Re-establish the session from the custom password after idle-lock. Throws if wrong. */
  unlockWithPassword(customPassword: string): Promise<Identity>;
  /** Slide the active-session window on user activity. */
  bumpActiveSession(): Promise<void>;
  /** Idle-lock: invalidate the active-session record (keeps device + quick-unlock). */
  invalidateActiveSession(): Promise<void>;
  /** "Forget this device": delete the device key + both blobs. */
  forgetDevice(): Promise<void>;
}

export interface AppDeps {
  session: SessionStore;
  /** The login userId (shown + used for the unlock handshake). */
  userId: string;
  /** Whether this account has published an identity yet (drives first-vs-returning login). */
  hasIdentity: boolean;
  /** Returning-login: fetch the wrapped private-keys blob out of band (see session store). */
  fetchWrapped: () => Promise<import("../crypto/types").WrappedKeys>;
  /** Contacts store (built AFTER unlock, when we hold `me`). */
  contacts: ContactsStore;
  /** Refresh the contact roster (delegates to the contacts store). */
  refreshContacts: () => Promise<void>;
  /** Conversation factory (binds a MessagesStore per contact). */
  conversations: ConversationFactory;
  /** The blob client (Task 3.1 ApiClient) for image upload/fetch. */
  blobClient: ImageBlobClient;
  /** Canvas-backed downscale step for outgoing images (injected — jsdom has none). */
  downscale: (bytes: Uint8Array, mime: string) => Promise<DownscaleResult>;
  /** Live presence signal (from the WS client's onPresence/onConnectionChange). */
  presence: PresenceMap;
  /** Whether the live socket is currently connected (from ws onConnectionChange). */
  connected: boolean;
  /**
   * Richer connection status for the header label (optional; falls back to `connected`).
   * "live" = WebSocket connected; "polling" = socket down but the HTTP fallback is still
   * reaching the server (messages flow with a small delay); "offline" = server unreachable.
   */
  connectionStatus?: "live" | "polling" | "offline";
  /** Our own public bundle (for display); optional. */
  me?: PublicBundle;
  /**
   * The device-bound quick-unlock store (optional — see QuickUnlockFacade). When present,
   * the App offers "set a quick password for this device" after a passphrase unlock,
   * auto-resumes an active session on load with no prompt, and shows a custom-password
   * screen (with a passphrase-fallback link) after idle-lock. Absent => the classic
   * passphrase-only flow, unchanged.
   */
  deviceUnlock?: QuickUnlockFacade;
  /**
   * Boot hint computed before mount (main.ts): the entry mode the App should start in.
   * "resume" — an active session was already resumed into `session` (start unlocked);
   * "quick" — a quick-unlock record exists (show the custom-password screen);
   * "passphrase" — the classic first-login/returning flow. Defaults to "passphrase" so
   * existing callers/tests are unchanged.
   */
  bootMode?: "resume" | "quick" | "passphrase";
  /** Called once we unlock, so the host can build contacts/ws bound to the identity. */
  onUnlocked?: (identity: Identity) => void;
  /** Called on lock/logout so the host can tear down ws etc. */
  onLock?: () => void;
  /**
   * Register (or clear with null) a callback the host invokes AFTER it auto-refreshes
   * the contact roster (a peer published their identity after we logged in — see the
   * LiveBootstrap late-peer auto-refresh). The UI sets this in a lifecycle effect to a
   * handler that re-syncs the roster + the active conversation, so a newly pinned peer
   * becomes openable and a live message from them renders WITHOUT a reload. OPTIONAL so
   * existing test doubles that predate it still type-check; when absent the roster only
   * refreshes on the explicit verify/reverify paths (the pre-fix behavior).
   *
   * SAFETY: this is a pure UI re-sync signal — the host's refresh only FIRST-PINS
   * unknown peers; a CHANGED key for an already-pinned contact stays BLOCKED and is
   * never auto-adopted (spec C3/H4). Nothing here adopts or swaps a key.
   */
  setContactsChangedHandler?: (handler: (() => void) | null) => void;
  /**
   * Emit an ephemeral "I am typing" signal for the conversation with `contactId`. The
   * host (LiveBootstrap) debounces it and relays it to the OTHER member only. Carries NO
   * message content. OPTIONAL so existing test doubles that predate it still type-check;
   * absent => no typing signal is sent (the classic behavior).
   */
  sendTyping?: (contactId: string) => void;
  /**
   * Whether the OTHER party in the conversation with `contactId` is currently typing
   * (drives the "<name> is typing…" note under the open conversation). Ephemeral, never
   * persisted. OPTIONAL — absent => the note never shows.
   */
  typingFor?: (contactId: string) => boolean;
  /**
   * In-tab OS-notification facade (optional — defaults to the real notify.ts wrapper,
   * resolved inside App so production needs no extra wiring). Injected so tests can drive
   * the permission toggle without the browser Notification API.
   */
  notif?: {
    available: () => boolean;
    permission: () => NotificationPermission | "unsupported";
    request: () => Promise<NotificationPermission | "unsupported">;
  };
  /**
   * Tell the host which conversation is currently ON SCREEN (null when none is visible —
   * e.g. the mobile list view, or after lock) so it can suppress a notification for the
   * conversation you are actively viewing. OPTIONAL — absent => no suppression signal.
   */
  setActiveConversation?: (cid: string | null) => void;
}

// ---------------------------------------------------------------------------
// Small presentational helpers
// ---------------------------------------------------------------------------

function initials(userId: string): string {
  return userId.slice(0, 2).toUpperCase();
}

function fmtTime(ts: number): string {
  try {
    return new Date(ts).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  } catch {
    return "";
  }
}

function fmtDate(ts: number): string {
  try {
    return new Date(ts).toLocaleDateString([], {
      weekday: "short",
      month: "short",
      day: "numeric",
    });
  } catch {
    return "";
  }
}

function dayKey(ts: number): string {
  const d = new Date(ts);
  return `${d.getFullYear()}-${d.getMonth()}-${d.getDate()}`;
}

/**
 * Escape a string for safe use inside a CSS attribute selector (`[data-msg-id="..."]`).
 * Prefers the native CSS.escape; falls back to escaping the characters that matter for the
 * selector when it is unavailable (older jsdom). msgIds are hex today, but escaping keeps
 * the lookup correct if the id format ever changes.
 */
function cssEscape(s: string): string {
  const cssApi = (globalThis as { CSS?: { escape?: (v: string) => string } }).CSS;
  if (cssApi?.escape) return cssApi.escape(s);
  return s.replace(/["\\\]]/g, "\\$&");
}

/**
 * A short single-line preview of a quoted message for the reply UI. The reply payload
 * carries only the quoted msgId; the snippet is rendered from LOCAL decrypted history.
 * Returns a friendly label for an image-only message and trims long bodies.
 */
function quoteSnippet(m: MessagePayload): string {
  const body = m.body.trim();
  if (body.length === 0) return m.attachment ? "Photo" : "Message";
  const oneLine = body.replace(/\s+/g, " ");
  return oneLine.length > 80 ? oneLine.slice(0, 79) + "…" : oneLine;
}

/** Group the file <input> accept string from the image module's allowlist. */
const ACCEPT = [...RASTER_MIME_ALLOWLIST].join(",");

/**
 * Extract the FIRST raster image File from a clipboard/drag DataTransfer-like object.
 * Returns null when there is no image, or the only image is OUTSIDE the raster allowlist
 * (svg/html/etc. are refused here — defence in depth before the vetted image pipeline,
 * which also re-validates). Text-only paste / drag yields null (ignored).
 */
function rasterImageFrom(
  dt: { items?: ArrayLike<{ kind: string; type: string; getAsFile(): File | null }>; files?: ArrayLike<File> } | null | undefined,
): File | null {
  if (!dt) return null;
  // Prefer items (clipboard paste exposes blobs via items.getAsFile()).
  if (dt.items) {
    for (let i = 0; i < dt.items.length; i++) {
      const it = dt.items[i];
      if (!it || it.kind !== "file") continue;
      if (!RASTER_MIME_ALLOWLIST.has(it.type)) continue;
      const file = it.getAsFile();
      if (file) return file;
    }
  }
  // Fall back to files (drag-and-drop typically populates dataTransfer.files).
  if (dt.files) {
    for (let i = 0; i < dt.files.length; i++) {
      const f = dt.files[i];
      if (f && RASTER_MIME_ALLOWLIST.has(f.type)) return f;
    }
  }
  return null;
}

// ---------------------------------------------------------------------------
// Inline line icons (currentColor stroke). Rendered as Preact SVG vnodes — NEVER
// via a raw-HTML string sink — so they keep the strict-CSP + Trusted-Types posture
// intact (spec C1/H6). Each SVG is decorative (aria-hidden + focusable false); the
// enclosing BUTTON always carries the accessible label.
// ---------------------------------------------------------------------------
function svgIcon(paths: ComponentChildren): ComponentChildren {
  return html`<svg
    class="sc-ico"
    viewBox="0 0 24 24"
    width="20"
    height="20"
    fill="none"
    stroke="currentColor"
    stroke-width="1.8"
    stroke-linecap="round"
    stroke-linejoin="round"
    aria-hidden="true"
    focusable="false"
  >${paths}</svg>`;
}
const IconBack = (): ComponentChildren => svgIcon(html`<path d="m15 18-6-6 6-6" />`);
const IconImage = (): ComponentChildren =>
  svgIcon(html`
    <rect x="3" y="3" width="18" height="18" rx="3.5" />
    <circle cx="8.5" cy="9" r="1.6" />
    <path d="m20.5 15.5-4.5-4.5L5 22" />
  `);
const IconSend = (): ComponentChildren =>
  svgIcon(html`<path d="M11 13 21 3" /><path d="M21 3 14.5 21 11 13 3 9.5 21 3Z" />`);
const IconReply = (): ComponentChildren =>
  svgIcon(html`<path d="M9 17 4 12l5-5" /><path d="M20 18v-1a5 5 0 0 0-5-5H4" />`);
const IconClose = (): ComponentChildren => svgIcon(html`<path d="M18 6 6 18M6 6l12 12" />`);

// ---------------------------------------------------------------------------
// Login / locked screens
// ---------------------------------------------------------------------------

interface LoginProps {
  userId: string;
  hasIdentity: boolean;
  busy: boolean;
  error: string | null;
  firstLogin: FirstLoginHandle | null;
  onBeginFirstLogin: () => void;
  onConfirmSaved: () => void;
  onUnlock: (passphrase: string) => void;
}

function LoginScreen(props: LoginProps): ComponentChildren {
  const [pass, setPass] = useState("");
  const [ack, setAck] = useState(false);

  // RETURNING login: passphrase input -> unlock.
  if (props.hasIdentity) {
    return html`
      <div class="sc-locked">
        <section class="sc-card" aria-labelledby="sc-login-title">
          <h1 id="sc-login-title" class="sc-wordmark">SecureChat</h1>
          <p class="sc-sub">Private, end-to-end encrypted messages. Locked.</p>
          <form
            onSubmit=${(e: Event) => {
              e.preventDefault();
              props.onUnlock(pass);
            }}
          >
            <label class="sc-label" for="sc-pass">Passphrase</label>
            <input
              id="sc-pass"
              class="sc-input"
              type="password"
              autocomplete="off"
              spellcheck=${false}
              placeholder="your eight-word passphrase"
              value=${pass}
              disabled=${props.busy}
              onInput=${(e: Event) => setPass((e.target as HTMLInputElement).value)}
            />
            <div style="height: var(--space-4)"></div>
            <button class="sc-btn sc-btn--block" type="submit" disabled=${props.busy || pass.length === 0}>
              ${props.busy ? "Unlocking…" : "Unlock"}
            </button>
          </form>
          ${props.error
            ? html`<p class="sc-error" role="alert">${props.error}</p>`
            : null}
        </section>
      </div>
    `;
  }

  // FIRST login: show the generated passphrase with a MANDATORY save-ack.
  if (props.firstLogin) {
    return html`
      <div class="sc-locked">
        <section class="sc-card" aria-labelledby="sc-first-title">
          <h1 id="sc-first-title" class="sc-wordmark">Save your passphrase</h1>
          <p class="sc-sub">
            This is the only way to unlock your account. There is
            <strong>no recovery</strong> — if you lose it, your messages are gone.
          </p>
          <div class="sc-passphrase" data-testid="sc-generated-passphrase">
            ${props.firstLogin.passphrase}
          </div>
          <label class="sc-ack">
            <input
              type="checkbox"
              checked=${ack}
              disabled=${props.busy}
              onChange=${(e: Event) => setAck((e.target as HTMLInputElement).checked)}
            />
            <span>I have saved this passphrase somewhere safe. I understand there is no recovery.</span>
          </label>
          <button
            class="sc-btn sc-btn--block"
            type="button"
            disabled=${!ack || props.busy}
            onClick=${props.onConfirmSaved}
          >
            ${props.busy ? "Creating…" : "Continue"}
          </button>
          ${props.error
            ? html`<p class="sc-error" role="alert">${props.error}</p>`
            : null}
        </section>
      </div>
    `;
  }

  // FIRST login entry: ask to generate.
  return html`
    <div class="sc-locked">
      <section class="sc-card" aria-labelledby="sc-welcome-title">
        <h1 id="sc-welcome-title" class="sc-wordmark">Welcome to SecureChat</h1>
        <p class="sc-sub">
          You are <strong>${props.userId}</strong>. We will generate a passphrase that
          encrypts your keys. Keep it safe — it is the only way in.
        </p>
        <button
          class="sc-btn sc-btn--block"
          type="button"
          disabled=${props.busy}
          onClick=${props.onBeginFirstLogin}
        >
          Generate my passphrase
        </button>
        ${props.error ? html`<p class="sc-error" role="alert">${props.error}</p>` : null}
      </section>
    </div>
  `;
}

// ---------------------------------------------------------------------------
// Device-bound quick-unlock screens (Cool Mist style)
// ---------------------------------------------------------------------------

interface QuickUnlockProps {
  userId: string;
  busy: boolean;
  error: string | null;
  onUnlock: (password: string) => void;
  onUsePassphrase: () => void;
  onForgetDevice: () => void;
}

/** After idle-lock on a device that has a quick-unlock record: ask for the custom password. */
function QuickUnlockScreen(props: QuickUnlockProps): ComponentChildren {
  const [pw, setPw] = useState("");
  return html`
    <div class="sc-locked">
      <section class="sc-card" aria-labelledby="sc-quick-title">
        <h1 id="sc-quick-title" class="sc-wordmark">Welcome back</h1>
        <p class="sc-sub">
          Enter your device password to unlock. This device is protected — your password
          only works here.
        </p>
        <form
          onSubmit=${(e: Event) => {
            e.preventDefault();
            props.onUnlock(pw);
          }}
        >
          <label class="sc-label" for="sc-quickpass">Device password</label>
          <input
            id="sc-quickpass"
            class="sc-input"
            type="password"
            autocomplete="off"
            spellcheck=${false}
            placeholder="your device password"
            value=${pw}
            disabled=${props.busy}
            onInput=${(e: Event) => setPw((e.target as HTMLInputElement).value)}
          />
          <div style="height: var(--space-4)"></div>
          <button
            class="sc-btn sc-btn--block"
            type="submit"
            data-testid="sc-quick-unlock"
            disabled=${props.busy || pw.length === 0}
          >
            ${props.busy ? "Unlocking…" : "Unlock"}
          </button>
        </form>
        ${props.error ? html`<p class="sc-error" role="alert">${props.error}</p>` : null}
        <div class="sc-quick-alt">
          <button class="sc-link" type="button" onClick=${props.onUsePassphrase} data-testid="sc-use-passphrase">
            Use my passphrase instead
          </button>
          <button class="sc-link" type="button" onClick=${props.onForgetDevice} data-testid="sc-forget-device-alt">
            Forget this device
          </button>
        </div>
      </section>
    </div>
  `;
}

interface SetupQuickProps {
  busy: boolean;
  error: string | null;
  onSet: (password: string) => void;
  onSkip: () => void;
}

/** Optional step shown right after a passphrase unlock: set a quick password for this device. */
function SetupQuickScreen(props: SetupQuickProps): ComponentChildren {
  const [pw, setPw] = useState("");
  const [confirm, setConfirm] = useState("");
  const mismatch = confirm.length > 0 && pw !== confirm;
  const strength = validatePasswordStrength(pw);
  const canSet = strength.ok && pw === confirm && !props.busy;
  return html`
    <div class="sc-locked">
      <section class="sc-card" aria-labelledby="sc-setup-title">
        <h1 id="sc-setup-title" class="sc-wordmark">Quick unlock on this device</h1>
        <p class="sc-sub">
          Set a password to unlock quickly on this device — at least 8 characters with a
          number and a special character. No need to type your full passphrase every time.
          Your passphrase still works everywhere and stays your only recovery. This is
          <strong>optional</strong>.
        </p>
        <form
          onSubmit=${(e: Event) => {
            e.preventDefault();
            if (canSet) props.onSet(pw);
          }}
        >
          <label class="sc-label" for="sc-setpass">Device password</label>
          <input
            id="sc-setpass"
            class="sc-input"
            type="password"
            autocomplete="off"
            spellcheck=${false}
            placeholder="a password just for this device"
            value=${pw}
            disabled=${props.busy}
            onInput=${(e: Event) => setPw((e.target as HTMLInputElement).value)}
          />
          <div style="height: var(--space-3)"></div>
          <label class="sc-label" for="sc-setpass2">Confirm</label>
          <input
            id="sc-setpass2"
            class="sc-input"
            type="password"
            autocomplete="off"
            spellcheck=${false}
            placeholder="repeat it"
            value=${confirm}
            disabled=${props.busy}
            onInput=${(e: Event) => setConfirm((e.target as HTMLInputElement).value)}
          />
          ${pw.length > 0 && !strength.ok ? html`<p class="sc-sub">${strength.reason}</p>` : null}
          ${mismatch ? html`<p class="sc-sub">The passwords don't match yet.</p>` : null}
          <div style="height: var(--space-4)"></div>
          <button class="sc-btn sc-btn--block" type="submit" data-testid="sc-set-quick" disabled=${!canSet}>
            ${props.busy ? "Saving…" : "Save quick password"}
          </button>
        </form>
        <button class="sc-link" type="button" onClick=${props.onSkip} data-testid="sc-skip-quick">
          Skip — keep using my passphrase
        </button>
        ${props.error ? html`<p class="sc-error" role="alert">${props.error}</p>` : null}
      </section>
    </div>
  `;
}

// ---------------------------------------------------------------------------
// Sidebar (DM list)
// ---------------------------------------------------------------------------

interface SidebarProps {
  meName: string;
  connected: boolean;
  connectionStatus?: "live" | "polling" | "offline";
  contacts: PublicBundle[];
  presence: PresenceMap;
  blockedIds: ReadonlySet<string>;
  activeId: string | null;
  /** Show the "Forget this device" control (a quick-unlock record exists on this device). */
  canForgetDevice: boolean;
  /** Show the "Enable notifications" control (available + permission still "default"). */
  canEnableNotifs: boolean;
  onSelect: (contactId: string) => void;
  onLock: () => void;
  onForgetDevice: () => void;
  onEnableNotifications: () => void;
}

function Sidebar(props: SidebarProps): ComponentChildren {
  return html`
    <aside class="sc-sidebar">
      <div class="sc-sidebar__head">
        <div class="sc-me">
          <span class="sc-me__name">${props.meName}</span>
          <span class="sc-me__status">
            ${(props.connectionStatus ?? (props.connected ? "live" : "offline")) === "offline"
              ? "Reconnecting…"
              : "Connected"}
          </span>
        </div>
        <div class="sc-sidebar__actions">
          ${props.canForgetDevice
            ? html`<button
                class="sc-btn sc-btn--ghost"
                type="button"
                data-testid="sc-forget-device"
                onClick=${props.onForgetDevice}
              >
                Forget this device
              </button>`
            : null}
          ${props.canEnableNotifs
            ? html`<button
                class="sc-btn sc-btn--ghost"
                type="button"
                data-testid="sc-enable-notifs"
                onClick=${props.onEnableNotifications}
              >
                Enable notifications
              </button>`
            : null}
          <button class="sc-btn sc-btn--ghost" type="button" onClick=${props.onLock}>
            Lock
          </button>
        </div>
      </div>
      <ul class="sc-dmlist" aria-label="Direct messages">
        ${props.contacts.length === 0
          ? html`<li class="sc-empty" style="padding: var(--space-5)">No contacts yet.</li>`
          : props.contacts.map((c) => {
              const online = props.presence[c.userId] === true;
              const blocked = props.blockedIds.has(c.userId);
              return html`
                <li>
                  <button
                    class="sc-dm"
                    type="button"
                    aria-current=${props.activeId === c.userId ? "true" : "false"}
                    onClick=${() => props.onSelect(c.userId)}
                  >
                    <span class="sc-dm__avatar" aria-hidden="true">${initials(c.userId)}</span>
                    <span class="sc-dm__main">
                      <span class="sc-dm__name">
                        ${c.userId}
                        <span
                          class=${online ? "sc-dot sc-dot--online" : "sc-dot"}
                          title=${online ? "online" : "offline"}
                          aria-label=${online ? "online" : "offline"}
                        ></span>
                      </span>
                      <span class="sc-dm__meta">
                        <span class="sc-lock-ind" aria-hidden="true">🔒</span>
                        ${blocked ? html`<span class="sc-badge-warn">identity changed — verify</span>` : null}
                      </span>
                    </span>
                  </button>
                </li>
              `;
            })}
      </ul>
    </aside>
  `;
}

// ---------------------------------------------------------------------------
// Image bubble (thumbnail -> lightbox), via memory-only object URLs.
// ---------------------------------------------------------------------------

interface ImageAttachmentProps {
  attachment: AttachmentRef;
  blobClient: ImageBlobClient;
  onLoaded: (img: LoadedImage) => void; // register for revoke-on-clear
  onOpenLightbox: (url: string) => void;
}

function ImageAttachment(props: ImageAttachmentProps): ComponentChildren {
  const [url, setUrl] = useState<string | null>(null);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    let cancelled = false;
    let loaded: LoadedImage | null = null;
    // v1: we carry ONLY the full-image ref (see app integration note); render a
    // scaled-down preview from the decrypted full image via CSS (max-width/height),
    // and the lightbox shows it full size. Deferred optimization: a separate
    // encrypted thumbnail blob (would change AttachmentRef — out of scope here).
    loadImageAttachment(props.attachment, props.blobClient)
      .then((img) => {
        if (cancelled) {
          img.revoke();
          return;
        }
        loaded = img;
        setUrl(img.url);
        props.onLoaded(img); // parent also tracks it; revoke() is idempotent
      })
      .catch(() => {
        if (!cancelled) setFailed(true);
      });
    // Free THIS row's decrypted-image object URL on real unmount — not only on the
    // parent's lock/switch sweep — so a long, active conversation does not accumulate
    // decrypted-image memory as rows scroll out or re-render. revoke() is idempotent,
    // so the parent's revokeAllImages() on lock/switch remains safe (no double-free).
    return () => {
      cancelled = true;
      if (loaded) loaded.revoke();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [props.attachment.blobId]);

  if (failed) {
    return html`<span class="sc-failed">Image unavailable</span>`;
  }
  if (url === null) {
    return html`<span class="sc-dm__meta">Loading image…</span>`;
  }
  return html`
    <img
      class="sc-thumb"
      src=${url}
      alt="attached image"
      onClick=${() => props.onOpenLightbox(url)}
    />
  `;
}

// ---------------------------------------------------------------------------
// Conversation pane
// ---------------------------------------------------------------------------

/** A locally-tracked send-failed row (for the retry affordance). */
interface FailedSend {
  id: string;
  body: string;
  /** The quoted msgId this failed send was replying to (preserved across retry), or null. */
  replyTo: string | null;
}

interface ConversationProps {
  contactId: string;
  meId: string;
  messages: MessagePayload[];
  chainError: boolean;
  blocked: boolean;
  blobClient: ImageBlobClient;
  failedSends: FailedSend[];
  sending: boolean;
  /** Send a message; `replyTo` (a quoted msgId) is carried into the signed payload. */
  onSend: (body: string, replyTo: string | null) => void;
  onRetry: (id: string) => void;
  onPickImage: (file: File) => void;
  onBack: () => void;
  onVerify: () => void;
  onLoadedImage: (img: LoadedImage) => void;
  onOpenLightbox: (url: string) => void;
  /** Emit a debounced "I am typing" signal (no-op if the host did not wire it). */
  onTyping: () => void;
  /** Whether the OTHER party is currently typing (drives the "is typing…" note). */
  peerTyping: boolean;
}

function Conversation(props: ConversationProps): ComponentChildren {
  const [draft, setDraft] = useState("");
  // The message currently being replied to (its msgId rides into the signed payload), or
  // null for a normal message. Cleared on send, on cancel, and when switching contacts.
  const [replyTo, setReplyTo] = useState<string | null>(null);
  // The msgId briefly highlighted after the user clicks a quoted preview (scroll target).
  const [highlightId, setHighlightId] = useState<string | null>(null);
  const fileRef = useRef<HTMLInputElement | null>(null);
  const scrollRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const el = scrollRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [props.messages.length, props.contactId]);

  // Reset the reply draft when the conversation changes (a reply target is per-conversation).
  useEffect(() => {
    setReplyTo(null);
    setHighlightId(null);
  }, [props.contactId]);

  // Look up any message by its msgId — used to render the quoted preview (sender + snippet)
  // from LOCAL decrypted history (the reply payload carries only the msgId, never the text).
  const byId = new Map<string, MessagePayload>();
  for (const m of props.messages) byId.set(m.msgId, m);

  // The message being replied to (for the compose banner), if it is in local history.
  const replyTarget = replyTo === null ? null : (byId.get(replyTo) ?? null);

  // Scroll to + briefly highlight the original message when its quoted preview is clicked.
  const jumpTo = (msgId: string) => {
    const root = scrollRef.current;
    const el = root?.querySelector(`[data-msg-id="${cssEscape(msgId)}"]`) as HTMLElement | null;
    if (el) el.scrollIntoView({ block: "center", behavior: "smooth" });
    setHighlightId(msgId);
    window.setTimeout(() => setHighlightId((cur) => (cur === msgId ? null : cur)), 1600);
  };

  const send = () => {
    const body = draft.trim();
    if (body.length === 0 || props.blocked) return;
    props.onSend(body, replyTo);
    setDraft("");
    setReplyTo(null);
  };

  // Build the rendered list with date separators, interleaving any failed sends.
  let lastDay = "";
  const rows: ComponentChildren[] = [];
  for (const m of props.messages) {
    const dk = dayKey(m.timestamp);
    if (dk !== lastDay) {
      lastDay = dk;
      rows.push(html`<div key=${"sep-" + dk} class="sc-datesep">${fmtDate(m.timestamp)}</div>`);
    }
    const mine = m.senderId === props.meId;
    // If this message replies to another, render a small quoted preview above the bubble.
    // The quoted message is looked up in LOCAL history by its msgId; if it is not held
    // (e.g. older than what we synced), show a graceful "original message" placeholder.
    const quoted = m.replyTo === null ? null : (byId.get(m.replyTo) ?? null);
    const quotePreview =
      m.replyTo === null
        ? null
        : quoted !== null
          ? html`<button
              type="button"
              class="sc-quote"
              data-testid="sc-quote"
              onClick=${() => jumpTo(quoted.msgId)}
              title="Go to the quoted message"
            >
              <span class="sc-quote__who">
                ${quoted.senderId === props.meId ? "You" : quoted.senderId}
              </span>
              <span class="sc-quote__text">${quoteSnippet(quoted)}</span>
            </button>`
          : html`<div class="sc-quote sc-quote--missing" data-testid="sc-quote-missing">
              <span class="sc-quote__text">original message</span>
            </div>`;
    const highlighted = highlightId === m.msgId;
    rows.push(html`
      <div
        key=${"m-" + m.msgId}
        class=${mine ? "sc-row sc-row--mine" : "sc-row sc-row--theirs"}
        data-msg-id=${m.msgId}
      >
        <div class=${highlighted ? "sc-bubble sc-bubble--highlight" : "sc-bubble"}>
          ${quotePreview}
          ${m.attachment
            ? html`<${ImageAttachment}
                attachment=${m.attachment}
                blobClient=${props.blobClient}
                onLoaded=${props.onLoadedImage}
                onOpenLightbox=${props.onOpenLightbox}
              />`
            : null}
          ${m.body ? html`<div data-testid="sc-body">${m.body}</div>` : null}
          <div class="sc-bubble__meta">${fmtTime(m.timestamp)}</div>
        </div>
        ${props.blocked
          ? null
          : html`<button
              type="button"
              class="sc-reply-btn"
              data-testid="sc-reply"
              aria-label="Reply to this message"
              title="Reply"
              onClick=${() => setReplyTo(m.msgId)}
            >
              ${IconReply()}
            </button>`}
      </div>
    `);
  }
  for (const f of props.failedSends) {
    rows.push(html`
      <div key=${"f-" + f.id} class="sc-row sc-row--mine">
        <div class="sc-bubble">
          <div data-testid="sc-body">${f.body}</div>
          <div class="sc-failed">
            <span>Not delivered</span>
            <button class="sc-retry" type="button" onClick=${() => props.onRetry(f.id)}>
              Retry
            </button>
          </div>
        </div>
      </div>
    `);
  }

  return html`
    <section class="sc-conv">
      <header class="sc-conv__head">
        <button class="sc-back" type="button" onClick=${props.onBack} aria-label="Back to conversations">
          ${IconBack()}
        </button>
        <span class="sc-conv__title">${props.contactId}</span>
        <span class="sc-conv__spacer"></span>
        <button class="sc-btn sc-btn--ghost" type="button" onClick=${props.onVerify}>
          Verify
        </button>
      </header>

      ${props.chainError
        ? html`<div class="sc-banner" role="alert" data-testid="sc-chain-banner">
            ⚠ Message history integrity warning — some messages may be missing or
            altered. Verify with your contact out of band.
          </div>`
        : null}

      ${props.blocked
        ? html`<div class="sc-banner" role="alert" data-testid="sc-blocked-banner">
            ⚠ This contact's identity changed. Messaging is paused until you re-verify
            their safety number out of band.
          </div>`
        : null}

      <div class="sc-messages" ref=${scrollRef}>
        ${rows.length === 0
          ? html`<div class="sc-empty" data-testid="sc-empty">
              No messages yet. Say hello — everything here is end-to-end encrypted.
            </div>`
          : rows}
      </div>

      ${props.peerTyping
        ? html`<div class="sc-typing" data-testid="sc-typing" aria-live="polite">
            ${props.contactId} is typing
            <span class="sc-typing__dots" aria-hidden="true"><i></i><i></i><i></i></span>
          </div>`
        : null}

      ${replyTo !== null
        ? html`<div class="sc-replybar" data-testid="sc-replybar">
            <div class="sc-replybar__body">
              <span class="sc-replybar__label">
                Replying to
                ${" "}
                ${replyTarget !== null
                  ? html`<strong
                      >${replyTarget.senderId === props.meId ? "yourself" : replyTarget.senderId}</strong
                    >`
                  : html`<strong>a message</strong>`}
              </span>
              <span class="sc-replybar__text">
                ${replyTarget !== null ? quoteSnippet(replyTarget) : "original message"}
              </span>
            </div>
            <button
              type="button"
              class="sc-iconbtn sc-replybar__cancel"
              data-testid="sc-reply-cancel"
              aria-label="Cancel reply"
              title="Cancel reply"
              onClick=${() => setReplyTo(null)}
            >
              ${IconClose()}
            </button>
          </div>`
        : null}

      <div
        class="sc-composer"
        onPaste=${(e: ClipboardEvent) => {
          if (props.blocked) return;
          const img = rasterImageFrom(
            e.clipboardData as unknown as Parameters<typeof rasterImageFrom>[0],
          );
          if (img) {
            // A pasted image goes through the SAME vetted pipeline as the upload button.
            // Prevent the default (which would otherwise insert a filename/text fragment).
            e.preventDefault();
            props.onPickImage(img);
          }
          // A text-only paste falls through to the textarea unchanged (ignored here).
        }}
        onDragOver=${(e: DragEvent) => {
          // Allow a drop only when not blocked; preventDefault enables the drop target.
          if (!props.blocked) e.preventDefault();
        }}
        onDrop=${(e: DragEvent) => {
          if (props.blocked) return;
          const img = rasterImageFrom(
            e.dataTransfer as unknown as Parameters<typeof rasterImageFrom>[0],
          );
          if (img) {
            e.preventDefault();
            props.onPickImage(img);
          }
        }}
      >
        <input
          ref=${fileRef}
          class="sc-visually-hidden"
          type="file"
          accept=${ACCEPT}
          data-testid="sc-file"
          onChange=${(e: Event) => {
            const input = e.target as HTMLInputElement;
            const file = input.files && input.files[0];
            if (file) props.onPickImage(file);
            input.value = "";
          }}
        />
        <button
          class="sc-iconbtn"
          type="button"
          aria-label="Attach image"
          disabled=${props.blocked}
          onClick=${() => fileRef.current?.click()}
        >
          ${IconImage()}
        </button>
        <textarea
          class="sc-composer__input"
          rows="1"
          placeholder=${props.blocked ? "Re-verify this contact to send" : "Message"}
          value=${draft}
          disabled=${props.blocked}
          data-testid="sc-composer"
          onInput=${(e: Event) => {
            setDraft((e.target as HTMLTextAreaElement).value);
            // Emit a debounced "typing" signal to the other member (no message text).
            props.onTyping();
          }}
          onKeyDown=${(e: KeyboardEvent) => {
            if (e.key === "Enter" && !e.shiftKey) {
              e.preventDefault();
              send();
            }
          }}
        ></textarea>
        <button
          class="sc-iconbtn"
          type="button"
          aria-label="Send"
          disabled=${props.blocked || props.sending || draft.trim().length === 0}
          data-testid="sc-send"
          onClick=${send}
        >
          ${IconSend()}
        </button>
      </div>
    </section>
  `;
}

// ---------------------------------------------------------------------------
// Verification / identity-changed modal
// ---------------------------------------------------------------------------

interface VerifyModalProps {
  contactId: string;
  safetyNumber: string;
  pendingSafetyNumber: string | null; // present only when a key change is pending
  blocked: boolean;
  onClose: () => void;
  onRefreshAndRecheck: () => void;
  onConfirm: () => void;
}

function VerifyModal(props: VerifyModalProps): ComponentChildren {
  return html`
    <div class="sc-backdrop" onClick=${props.onClose}>
      <div
        class="sc-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="sc-verify-title"
        onClick=${(e: Event) => e.stopPropagation()}
      >
        <h2 id="sc-verify-title" class="sc-modal__title">
          ${props.blocked ? "Identity changed — re-verify" : "Verify safety number"}
        </h2>
        ${props.blocked
          ? html`<p class="sc-sub">
              ${props.contactId}'s key changed. Compare the
              <strong>new</strong> safety number below with them on a call or in person
              <strong>before</strong> you confirm. Until then, messaging stays paused.
            </p>`
          : html`<p class="sc-sub">
              Compare this number with ${props.contactId} out of band (a call or in
              person) to be sure no one is in the middle.
            </p>`}

        <div class="sc-label">Current key</div>
        <div class="sc-safety" data-testid="sc-safety">${props.safetyNumber}</div>

        ${props.pendingSafetyNumber !== null
          ? html`
              <div class="sc-label">New (pending) key</div>
              <div class="sc-safety" data-testid="sc-pending-safety">
                ${props.pendingSafetyNumber}
              </div>
            `
          : null}

        <div class="sc-modal__actions">
          ${props.blocked
            ? html`
                <button class="sc-btn sc-btn--ghost" type="button" onClick=${props.onRefreshAndRecheck}>
                  Refresh &amp; re-check live key
                </button>
                <button class="sc-btn" type="button" onClick=${props.onConfirm}>
                  I verified — confirm new key
                </button>
              `
            : html`<button class="sc-btn" type="button" onClick=${props.onClose}>Done</button>`}
        </div>
      </div>
    </div>
  `;
}

// ---------------------------------------------------------------------------
// Lightbox
// ---------------------------------------------------------------------------

function Lightbox(props: { url: string; onClose: () => void }): ComponentChildren {
  return html`
    <div class="sc-lightbox" onClick=${props.onClose} role="dialog" aria-label="Full image">
      <img src=${props.url} alt="attached image, full size" />
    </div>
  `;
}

// ---------------------------------------------------------------------------
// The App — orchestrates locked <-> unlocked and the conversation wiring.
// ---------------------------------------------------------------------------

interface AppState {
  locked: boolean;
  hasIdentity: boolean;
  busy: boolean;
  error: string | null;
  firstLogin: FirstLoginHandle | null;
  contacts: PublicBundle[];
  blockedIds: string[];
  activeId: string | null;
  messages: MessagePayload[];
  chainError: boolean;
  sending: boolean;
  failedSends: FailedSend[];
  verifyOpen: boolean;
  lightboxUrl: string | null;
  mobileView: "list" | "conv";
  /**
   * Quick-unlock (device-bound custom password) screen is showing instead of the
   * passphrase login. Set on boot when an active session is absent but a quick-unlock
   * record exists, or after an idle-lock. The user can fall back to the passphrase.
   */
  quickMode: boolean;
  /**
   * The "set a quick password for this device" step is showing after a passphrase
   * unlock (optional — the user may skip and stay passphrase-only).
   */
  setupOpen: boolean;
  /**
   * A quick-unlock record exists on this device (so we show the in-app "Forget this
   * device" control). Refreshed after unlock / setup / forget.
   */
  deviceRecordPresent: boolean;
  /**
   * Browser notification permission state ("default" => we still offer the Enable
   * control; "granted"/"denied"/"unsupported" => hide it). Set on init + after the user
   * clicks Enable notifications.
   */
  notifPermission: NotificationPermission | "unsupported";
}

export function App(props: { deps: AppDeps }): ComponentChildren {
  const { deps } = props;
  // In-tab notification facade: a test may inject `deps.notif`; otherwise use the real
  // notify.ts wrapper (so production needs no extra wiring). Each is a thin, stateless
  // function set, so resolving it per render is free.
  const notif = deps.notif ?? {
    available: notificationsAvailable,
    permission: notificationPermission,
    request: requestNotificationPermission,
  };
  const [, forceTick] = useReducer((n: number) => n + 1, 0);
  const force = () => forceTick(undefined);

  // All view state is held in a ref so we can mutate it imperatively from async
  // store callbacks and force a re-render. (Plain state would batch awkwardly with
  // the imperative store APIs.) NONE of this touches web storage.
  const stateRef = useRef<AppState>({
    locked: deps.session.isLocked(),
    hasIdentity: deps.hasIdentity,
    busy: false,
    error: null,
    firstLogin: null,
    contacts: [],
    blockedIds: [],
    activeId: null,
    messages: [],
    chainError: false,
    sending: false,
    failedSends: [],
    verifyOpen: false,
    lightboxUrl: null,
    mobileView: "list",
    // Boot in quick-unlock mode iff main.ts resolved bootMode === "quick" (an active
    // session was not resumable but a device quick-unlock record exists). "resume" means
    // main.ts already adopted the resumed identity into the session, so the App starts
    // UNLOCKED (session.isLocked() === false). Default: classic passphrase flow.
    quickMode: deps.bootMode === "quick",
    setupOpen: false,
    deviceRecordPresent: deps.bootMode === "quick",
    notifPermission: notif.permission(),
  });
  const s = stateRef.current;
  const set = (patch: Partial<AppState>) => {
    Object.assign(stateRef.current, patch);
    force();
  };

  // The MessagesStore for the active conversation + a registry of loaded images so
  // we can revoke EVERY object URL on lock / clear (spec C1).
  const convRef = useRef<MessagesStore | null>(null);
  const loadedImagesRef = useRef<LoadedImage[]>([]);
  // The live unlocked Identity, held in a ref ONLY for the "set a quick password"
  // step (so the setup handler can seal THIS identity under the device key). It is the
  // SAME in-memory object the session store holds — never persisted by the App — and is
  // dropped on every lock via clearViewState (the ref is nulled in hardLock below).
  const unlockedIdentityRef = useRef<Identity | null>(null);
  // True while a "forget this device" is in flight, so a racing activity-bump cannot
  // re-create the session record after forgetDevice() deletes it (see onActivity).
  const forgettingRef = useRef(false);

  const registerImage = (img: LoadedImage) => {
    loadedImagesRef.current.push(img);
  };
  const revokeAllImages = () => {
    for (const img of loadedImagesRef.current) img.revoke();
    loadedImagesRef.current = [];
  };

  /**
   * Drop ALL in-memory view state + revoke every image URL (lock/logout/BFCache).
   * `quickMode` controls which locked screen shows next: true => the device custom-
   * password screen (used when a quick-unlock record exists), false => the classic
   * passphrase login. It NEVER touches the at-rest device records (that is the device-
   * unlock store's job); it only resets the rendered view.
   */
  const clearViewState = (quickMode = false) => {
    revokeAllImages();
    convRef.current = null;
    deps.setActiveConversation?.(null); // nothing on screen -> notifications resume
    set({
      locked: true,
      contacts: [],
      blockedIds: [],
      activeId: null,
      messages: [],
      chainError: false,
      sending: false,
      failedSends: [],
      verifyOpen: false,
      lightboxUrl: null,
      mobileView: "list",
      firstLogin: null,
      error: null,
      quickMode,
      setupOpen: false,
    });
  };

  /**
   * The ONE TRUE hard-lock path (spec M5 / F-CRIT). ALWAYS, in order:
   *   1. deps.session.lock()  — drop the in-memory identity + cancel the idle timer.
   *   2. deps.onLock?.()      — LiveBootstrap teardown: close the ws, drop
   *                             api/identity/contacts/convCache (the real key holders,
   *                             so the socket can no longer decrypt frames into a cache
   *                             and private keys stop lingering in the ApiClient).
   *   3. clearViewState()     — revoke EVERY registered image object URL + wipe the
   *                             rendered conversation/DM state, returning to locked.
   * Idempotent: a second call after the store is already locked still re-runs the
   * teardown harmlessly (lock() is idempotent, onLock clears already-null refs,
   * clearViewState revokes an empty registry). Every lock trigger funnels through here
   * so there is no inconsistent path that locks the session but leaves the ws alive.
   */
  const hardLock = (quickMode = false) => {
    deps.session.lock();
    deps.onLock?.();
    unlockedIdentityRef.current = null; // drop the setup-step identity reference
    clearViewState(quickMode);
  };

  /**
   * User activity: slide BOTH idle windows — the in-memory session auto-lock timer AND
   * the device-bound active-session record's `expiresAt` (so a refresh keeps resuming
   * while the user is active). A no-op while locked. The IndexedDB bump is fire-and-
   * forget (never blocks the UI); a failed bump just means the window does not extend.
   */
  const onActivity = () => {
    if (deps.session.isLocked()) return;
    // Suppress the device-record bump while a forget is in flight: the click that fires
    // forgetDevice ALSO fires a pointerdown -> onActivity, and a bump's read-then-put
    // could otherwise land AFTER forget's delete and resurrect the session record.
    if (forgettingRef.current) {
      deps.session.touch();
      return;
    }
    deps.session.touch();
    if (deps.deviceUnlock) void deps.deviceUnlock.bumpActiveSession().catch(() => {});
  };

  /**
   * Idle-lock + explicit-lock + forget-device path. UNLIKE the bare hardLock (pagehide /
   * BFCache, which must leave the active session so a refresh-within-window resumes),
   * this INVALIDATES the active-session record so re-entry requires the custom password
   * (idle/explicit lock) or the passphrase (forget). It then lands on the right locked
   * screen: the device custom-password screen when a quick-unlock record still exists,
   * else the classic passphrase login. The device key + quick-unlock record are LEFT
   * intact (the feature's point); only forgetDevice() (separate) wipes those.
   *
   * It runs the full hardLock teardown FIRST (memory keys gone immediately), then does
   * the IndexedDB invalidation + screen decision asynchronously — so the security-
   * critical in-memory wipe is never delayed by IndexedDB I/O. Fails safe: if the
   * device-unlock store is absent or errors, we fall back to the passphrase screen.
   */
  const lockToReentry = () => {
    hardLock(false); // synchronous: drop in-memory keys + ws + view NOW (F-CRIT)
    const du = deps.deviceUnlock;
    if (!du) return; // classic passphrase-only mode — nothing device-bound to manage
    void (async () => {
      try {
        await du.invalidateActiveSession();
        const hasQuick = await du.hasQuickUnlock();
        // Only flip to the quick-unlock screen if we are STILL locked (a fast re-unlock
        // could have raced this async work — never override a live session's screen).
        if (stateRef.current.locked && hasQuick) set({ quickMode: true });
      } catch {
        /* fail safe: stay on the passphrase screen (already set by hardLock) */
      }
    })();
  };

  const doLock = () => lockToReentry();

  // Lifecycle: hard-lock on pagehide AND on a stale pageshow (BFCache restore) — a
  // back-forward-cache restore could otherwise re-show decrypted content from the
  // frozen page. The INACTIVITY timer fire uses lockToReentry (it ALSO invalidates the
  // active session so a post-idle refresh needs the custom password); pagehide/pageshow
  // use the bare hardLock so a normal reload WITHIN the window can still auto-resume
  // (pagehide fires on reload — invalidating there would defeat stay-logged-in).
  useEffect(() => {
    // Idle timer → full teardown + invalidate the active session (post-idle needs PW).
    deps.session.setAutoLockHandler(() => lockToReentry());
    const onPageHide = () => hardLock(stateRef.current.quickMode);
    const onPageShow = (e: PageTransitionEvent) => {
      // `persisted` => restored from BFCache, or the store auto-locked while away:
      // force a clean locked slate. Bare hardLock (NOT lockToReentry) so the active
      // session record survives a within-window reload and the next load auto-resumes.
      if (e.persisted || deps.session.isLocked()) {
        hardLock(stateRef.current.quickMode);
      }
    };
    const onVisibility = () => {
      if (deps.session.isLocked() && !stateRef.current.locked) hardLock(stateRef.current.quickMode);
    };
    window.addEventListener("pagehide", onPageHide);
    window.addEventListener("pageshow", onPageShow as EventListener);
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      deps.session.setAutoLockHandler(null);
      window.removeEventListener("pagehide", onPageHide);
      window.removeEventListener("pageshow", onPageShow as EventListener);
      document.removeEventListener("visibilitychange", onVisibility);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Late-peer auto-refresh (the gap fix): register a handler the host calls AFTER it
  // re-fetches /contacts (on WS reconnect / a calm interval / an inbound frame from a
  // not-yet-pinned peer). It re-syncs the roster so a newly first-pinned peer appears +
  // is openable, and refreshes the active conversation so a live message from them
  // renders WITHOUT a reload. The host's refresh only FIRST-PINS unknown peers; a
  // changed key for a pinned contact stays blocked (spec C3/H4) — this is a pure
  // re-render signal, never a key adoption. Unregister on unmount.
  useEffect(() => {
    deps.setContactsChangedHandler?.(() => {
      if (stateRef.current.locked) return; // ignore a stray callback after lock
      syncContacts();
      refreshMessages();
    });
    return () => deps.setContactsChangedHandler?.(null);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Boot-resume wiring: when main.ts resolved bootMode === "resume", it already adopted
  // the resumed identity into the session AND called bootstrap.onUnlocked(...), so we are
  // mounted UNLOCKED but the post-unlock contacts refresh has NOT run yet (that normally
  // lives in afterUnlock). Run it once here so the roster appears on an auto-resumed
  // refresh exactly as after a passphrase unlock. We do NOT call onUnlocked again (main.ts
  // did). Records the device-record presence so the in-app "Forget this device" shows.
  useEffect(() => {
    if (deps.bootMode !== "resume" || deps.session.isLocked()) return;
    const id = deps.session.requireIdentity();
    unlockedIdentityRef.current = id;
    void (async () => {
      if (deps.deviceUnlock) {
        try {
          set({ deviceRecordPresent: await deps.deviceUnlock.hasQuickUnlock() });
        } catch {
          /* leave deviceRecordPresent as-is */
        }
      }
      try {
        await deps.refreshContacts();
      } catch {
        /* non-fatal — roster just stays empty until the next refresh */
      }
      syncContacts();
    })();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // --- login handlers ------------------------------------------------------
  // `offerSetup` is true ONLY after a PASSPHRASE unlock/first-login when the device
  // supports quick-unlock and none is set up yet — then we show the optional "set a quick
  // password for this device" step. It is false for a quick-unlock / auto-resume entry
  // (those already used the device path).
  const afterUnlock = async (identity: Identity, offerSetup = false) => {
    unlockedIdentityRef.current = identity;
    deps.onUnlocked?.(identity);
    let setupOpen = false;
    let deviceRecordPresent = false;
    if (deps.deviceUnlock?.isSupported()) {
      try {
        deviceRecordPresent = await deps.deviceUnlock.hasQuickUnlock();
      } catch {
        deviceRecordPresent = false;
      }
      // Offer the setup step only after a PASSPHRASE entry on a device with no record yet.
      setupOpen = offerSetup && !deviceRecordPresent;
    }
    set({
      locked: false,
      busy: false,
      error: null,
      firstLogin: null,
      quickMode: false,
      setupOpen,
      deviceRecordPresent,
    });
    try {
      await deps.refreshContacts();
    } catch {
      /* a contacts refresh failure is non-fatal; the list just stays empty */
    }
    syncContacts();
  };

  const onBeginFirstLogin = async () => {
    set({ busy: true, error: null });
    try {
      const handle = await deps.session.beginFirstLogin(deps.userId);
      set({ busy: false, firstLogin: handle });
    } catch {
      set({ busy: false, error: "Could not start sign-up. Please try again." });
    }
  };

  const onConfirmSaved = async () => {
    const handle = stateRef.current.firstLogin;
    if (!handle) return;
    set({ busy: true, error: null });
    try {
      const identity = await handle.confirmSaved();
      set({ hasIdentity: true });
      await afterUnlock(identity, /* offerSetup */ true);
    } catch {
      set({ busy: false, error: "Could not create your account. Please try again." });
    }
  };

  const onUnlock = async (passphrase: string) => {
    set({ busy: true, error: null });
    try {
      const wrapped = await deps.fetchWrapped();
      const identity = await deps.session.unlock(deps.userId, passphrase, wrapped);
      await afterUnlock(identity, /* offerSetup */ true);
    } catch {
      // Calm, generic, fail-closed — never leak whether it was the passphrase, the
      // network, or the server. The store stays locked.
      set({ busy: false, error: "Could not unlock. Check your passphrase and try again." });
    }
  };

  // --- device-bound quick-unlock handlers ----------------------------------
  /** Set a custom quick password for THIS device (the optional post-unlock step). */
  const onSetupQuick = async (customPassword: string) => {
    const du = deps.deviceUnlock;
    const identity = unlockedIdentityRef.current;
    if (!du || !identity) {
      set({ setupOpen: false });
      return;
    }
    set({ busy: true, error: null });
    try {
      await du.setupQuickUnlock(identity, customPassword);
      set({ busy: false, setupOpen: false, error: null, deviceRecordPresent: true });
    } catch {
      set({ busy: false, error: "Could not set the quick password. You can try again or skip." });
    }
  };

  /** Skip the quick-password step — stay passphrase-only on this device. */
  const onSkipSetup = () => set({ setupOpen: false });

  /**
   * Ask the browser for notification permission. Triggered by the sidebar "Enable
   * notifications" button (a user gesture — browsers block auto-requests). Records the
   * resulting permission so the control hides once granted/denied.
   */
  const onEnableNotifications = async () => {
    const p = await notif.request();
    set({ notifPermission: p });
  };

  /** Re-enter after idle-lock with the device custom password (+ the device key). */
  const onQuickUnlock = async (customPassword: string) => {
    const du = deps.deviceUnlock;
    if (!du) return;
    set({ busy: true, error: null });
    try {
      const identity = await du.unlockWithPassword(customPassword);
      await deps.session.resumeIdentity(deps.userId, identity);
      await afterUnlock(identity, /* offerSetup */ false);
    } catch {
      // Fail closed: no keys, calm error, the passphrase fallback link stays available.
      set({ busy: false, error: "Could not unlock. Check your password, or use your passphrase." });
    }
  };

  /**
   * "Use my passphrase instead" (recovery from a forgotten custom password): leave the
   * quick-unlock screen for the classic passphrase login. The device records are LEFT in
   * place (a successful passphrase unlock can reset the custom password via the setup
   * step, which re-keys the quick-unlock blob). The user can also Forget this device.
   */
  const onUsePassphraseInstead = () => set({ quickMode: false, error: null });

  /**
   * "Forget this device": wipe the device key + both blobs, then drop to the passphrase
   * screen. Next entry requires the master passphrase. Available from the quick-unlock
   * screen (recovery) and from inside the app (sign-out-of-device).
   */
  const onForgetDevice = async () => {
    const du = deps.deviceUnlock;
    forgettingRef.current = true; // block any racing activity-bump from this same click
    set({ busy: true });
    try {
      await du?.forgetDevice();
    } catch {
      /* best-effort wipe; we still drop to the passphrase screen */
    } finally {
      forgettingRef.current = false;
    }
    set({ busy: false });
    hardLock(/* quickMode */ false); // back to the passphrase login, memory cleared
  };

  // --- contacts ------------------------------------------------------------
  function syncContacts(): void {
    set({
      contacts: deps.contacts.list(),
      blockedIds: deps.contacts.blockedContacts(),
    });
  }

  // --- conversation --------------------------------------------------------
  const refreshMessages = () => {
    const conv = convRef.current;
    if (!conv) return;
    set({ messages: conv.messages(), chainError: conv.hasChainError() });
  };

  const openConversation = async (contactId: string) => {
    // Switching conversations: revoke the prior view's image URLs.
    revokeAllImages();
    const conv = deps.conversations.open(contactId);
    convRef.current = conv;
    // This conversation is now ON SCREEN — tell the host so a live message for it does
    // not raise a redundant notification while you are reading it.
    deps.setActiveConversation?.(deps.conversations.convIdFor(contactId));
    set({
      activeId: contactId,
      messages: conv.messages(),
      chainError: conv.hasChainError(),
      failedSends: [],
      mobileView: "conv",
    });
    try {
      await conv.sync();
    } catch {
      // sync surfaces gaps/forks loudly via hasChainError(); reflect that.
    }
    refreshMessages();
  };

  const onSend = async (body: string, replyTo: string | null = null) => {
    const conv = convRef.current;
    if (!conv) return;
    set({ sending: true });
    try {
      // The quoted msgId rides INSIDE the signed canonical payload (tamper-evident); the
      // wire envelope stays opaque. attachment is null for a text reply.
      await conv.send(body, null, replyTo);
      set({ sending: false });
      refreshMessages();
    } catch {
      set({
        sending: false,
        failedSends: [
          ...stateRef.current.failedSends,
          { id: cryptoRandomId(), body, replyTo },
        ],
      });
    }
  };

  const onRetry = async (id: string) => {
    const failed = stateRef.current.failedSends.find((f) => f.id === id);
    if (!failed) return;
    set({
      failedSends: stateRef.current.failedSends.filter((f) => f.id !== id),
    });
    await onSend(failed.body, failed.replyTo);
  };

  const onPickImage = async (file: File) => {
    const conv = convRef.current;
    const contactId = stateRef.current.activeId;
    if (!conv || contactId === null) return;
    // Authoritative block for the IMAGE path too (spec C3/H4): if the contact is blocked
    // / identity-changed / unverified, refuse BEFORE we encrypt + upload the blob — so no
    // ciphertext or blob metadata leaves the device, not just no message POST. The store's
    // recipientGuard would refuse conv.send() anyway, but that runs only AFTER the upload,
    // so we must gate here as well. (The attach button is also disabled while blocked.)
    if (deps.contacts.isBlocked(contactId)) return;
    set({ sending: true });
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      // C3 — prepareImageAttachment returns the SINGLE full (downscaled) AttachmentRef
      // (v1 carries no thumbnail; the on-screen preview is a CSS-scaled render of the
      // decrypted full image). A separate encrypted thumbnail would need an AttachmentRef
      // schema change (which is signed) — out of scope here.
      const fullRef = await prepareImageAttachment({
        bytes,
        mime: file.type,
        convId: deps.conversations.convIdFor(contactId),
        blobClient: deps.blobClient,
        downscale: deps.downscale,
      });
      await conv.send("", fullRef);
      set({ sending: false });
      refreshMessages();
    } catch {
      set({ sending: false, error: "Could not send the image. Please try again." });
    }
  };

  // --- verification --------------------------------------------------------
  const activeBlocked = (): boolean => {
    const id = stateRef.current.activeId;
    return id !== null && deps.contacts.isBlocked(id);
  };

  const onVerify = () => set({ verifyOpen: true });

  const onRefreshAndRecheck = async () => {
    try {
      await deps.refreshContacts();
    } catch {
      /* non-fatal */
    }
    syncContacts();
    force();
  };

  const onConfirmReverify = async () => {
    const id = stateRef.current.activeId;
    if (id === null) return;
    deps.contacts.confirmReverify(id);
    syncContacts();
    // spec C3 — KEY-EPOCH adoption (the correctness fix): a re-pin to the new key must
    // point NEW sends at the CURRENT bundle WITHOUT losing history or resetting the seq
    // chain. Prefer an in-place rekey() (keeps the committed history + seq high-water);
    // fall back to invalidate()+open()+sync() (which now re-fetches + re-decrypts history
    // under the per-keyId sender lookup, so old messages still verify and the seq
    // high-water is rebuilt). Only do this once the re-verify actually succeeded.
    if (!deps.contacts.isBlocked(id)) {
      // If this is the active conversation, refresh it now against the new bundle so the
      // open store's recipients are current (not just future opens).
      if (stateRef.current.activeId === id) {
        revokeAllImages();
        // In-place rekey keeps committed history + seq; only fall back to a rebuild when
        // no cached store exists (or a pre-fix factory has no rekey()).
        let conv = deps.conversations.rekey?.(id) ?? null;
        if (conv === null) {
          deps.conversations.invalidate(id);
          conv = deps.conversations.open(id);
        }
        convRef.current = conv;
        set({
          messages: conv.messages(),
          chainError: conv.hasChainError(),
          failedSends: [],
          verifyOpen: false,
        });
        try {
          // Re-sync so any history/backfill re-verifies under the retained old key + the
          // current key; preserves the chain (no fork) across the rotation.
          await conv.sync();
        } catch {
          /* sync surfaces gaps/forks via hasChainError(); reflect below */
        }
        refreshMessages();
      } else {
        // Not active: drop the cache so the next open() rebuilds against the new bundle
        // (history is re-fetched + re-verified on that open's sync via the per-keyId lookup).
        deps.conversations.invalidate(id);
        set({ verifyOpen: false });
      }
    } else {
      // Still blocked (server reverted / refused): keep the modal open + warning.
      force();
    }
  };

  // --- render --------------------------------------------------------------
  if (s.locked) {
    // Quick-unlock (device custom password) screen — shown when a quick-unlock record
    // exists and we are NOT in an active session (boot-without-resume, or post idle/lock).
    // Always offers the passphrase fallback + forget-device (recovery paths).
    if (s.quickMode && deps.deviceUnlock) {
      return html`
        <div class="sc-app">
          <${QuickUnlockScreen}
            userId=${deps.userId}
            busy=${s.busy}
            error=${s.error}
            onUnlock=${onQuickUnlock}
            onUsePassphrase=${onUsePassphraseInstead}
            onForgetDevice=${onForgetDevice}
          />
        </div>
      `;
    }
    return html`
      <div class="sc-app">
        <${LoginScreen}
          userId=${deps.userId}
          hasIdentity=${s.hasIdentity}
          busy=${s.busy}
          error=${s.error}
          firstLogin=${s.firstLogin}
          onBeginFirstLogin=${onBeginFirstLogin}
          onConfirmSaved=${onConfirmSaved}
          onUnlock=${onUnlock}
        />
      </div>
    `;
  }

  // Unlocked but the optional "set a quick password for this device" step is showing.
  if (s.setupOpen && deps.deviceUnlock) {
    return html`
      <div class="sc-app">
        <${SetupQuickScreen}
          busy=${s.busy}
          error=${s.error}
          onSet=${onSetupQuick}
          onSkip=${onSkipSetup}
        />
      </div>
    `;
  }

  const blocked = activeBlocked();
  const activeId = s.activeId;

  let safety = "";
  let pendingSafety: string | null = null;
  if (s.verifyOpen && activeId !== null) {
    try {
      safety = deps.contacts.safetyNumber(activeId);
    } catch {
      safety = "";
    }
    try {
      pendingSafety = deps.contacts.isBlocked(activeId)
        ? deps.contacts.pendingSafetyNumber(activeId)
        : null;
    } catch {
      pendingSafety = null;
    }
  }

  return html`
    <div
      class="sc-app"
      onPointerDown=${onActivity}
      onKeyDown=${onActivity}
    >
      <div class="sc-shell" data-view=${s.mobileView}>
        ${s.error
          ? html`<div class="sc-banner" role="alert" data-testid="sc-error-banner">
              <span>${s.error}</span>
              <button type="button" onClick=${() => set({ error: null })}>Dismiss</button>
            </div>`
          : null}
        <${Sidebar}
          meName=${deps.userId}
          connected=${deps.connected}
          connectionStatus=${deps.connectionStatus}
          contacts=${s.contacts}
          presence=${deps.presence}
          blockedIds=${new Set(s.blockedIds)}
          activeId=${activeId}
          canForgetDevice=${s.deviceRecordPresent && deps.deviceUnlock != null}
          canEnableNotifs=${notif.available() && s.notifPermission === "default"}
          onSelect=${openConversation}
          onLock=${doLock}
          onForgetDevice=${onForgetDevice}
          onEnableNotifications=${onEnableNotifications}
        />
        ${activeId === null
          ? html`<section class="sc-conv">
              <div class="sc-empty" data-testid="sc-no-conv" style="margin: auto">
                Select a conversation to start messaging.
              </div>
            </section>`
          : html`<${Conversation}
              contactId=${activeId}
              meId=${deps.userId}
              messages=${s.messages}
              chainError=${s.chainError}
              blocked=${blocked}
              blobClient=${deps.blobClient}
              failedSends=${s.failedSends}
              sending=${s.sending}
              onSend=${onSend}
              onRetry=${onRetry}
              onPickImage=${onPickImage}
              onBack=${() => {
                deps.setActiveConversation?.(null); // back to the list -> nothing on screen
                set({ mobileView: "list" });
              }}
              onVerify=${onVerify}
              onLoadedImage=${registerImage}
              onOpenLightbox=${(url: string) => set({ lightboxUrl: url })}
              onTyping=${() => deps.sendTyping?.(activeId)}
              peerTyping=${deps.typingFor?.(activeId) === true}
            />`}
      </div>

      ${s.verifyOpen && activeId !== null
        ? html`<${VerifyModal}
            contactId=${activeId}
            safetyNumber=${safety}
            pendingSafetyNumber=${pendingSafety}
            blocked=${blocked}
            onClose=${() => set({ verifyOpen: false })}
            onRefreshAndRecheck=${onRefreshAndRecheck}
            onConfirm=${onConfirmReverify}
          />`
        : null}

      ${s.lightboxUrl !== null
        ? html`<${Lightbox} url=${s.lightboxUrl} onClose=${() => set({ lightboxUrl: null })} />`
        : null}
    </div>
  `;
}

/** A random id for transient client-side rows (failed-send tracking only). */
function cryptoRandomId(): string {
  const b = new Uint8Array(8);
  crypto.getRandomValues(b);
  let h = "";
  for (const x of b) h += x.toString(16).padStart(2, "0");
  return h;
}
