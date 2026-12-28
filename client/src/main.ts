// SecureChat client entry. Bootstraps the security posture (Trusted Types policy +
// libsodium init), then mounts the Cool Mist UI (Task 3.6) wired to the Phase 3
// stores. All key/plaintext state stays MEMORY-ONLY (spec C1/M5); this module makes
// ZERO web-storage writes.

import { render } from "preact";
import { html } from "htm/preact";
import { ready } from "./crypto/sodium";
import "./ui/theme.css";
import { App, type AppDeps, type PresenceMap } from "./ui/app";

import { ApiClient } from "./api/client";
import { SessionStore } from "./store/session";
import { LiveBootstrap } from "./store/live_bootstrap";
import { DeviceUnlockStore } from "./store/device_unlock";

// Trusted Types policy (CSP `require-trusted-types-for 'script'; trusted-types
// securechat`). We never build HTML from strings — message text is rendered with
// textContent only (spec H6) — so this policy deliberately REFUSES to create
// markup; its presence satisfies the CSP for any unavoidable framework sink and
// makes an accidental HTML sink throw rather than inject.
function installTrustedTypesPolicy(): void {
  const tt = (window as unknown as { trustedTypes?: TrustedTypePolicyFactory })
    .trustedTypes;
  if (!tt) return; // Non-supporting browser: CSP still blocks inline/eval.
  try {
    tt.createPolicy("securechat", {
      createHTML: () => {
        throw new Error("SecureChat: HTML sinks are forbidden (render textContent only)");
      },
      createScript: () => {
        throw new Error("SecureChat: dynamic script is forbidden");
      },
      createScriptURL: () => {
        throw new Error("SecureChat: dynamic script URLs are forbidden");
      },
    });
  } catch {
    // Policy already created (e.g. HMR re-run) — ignore.
  }
}

async function main(): Promise<void> {
  installTrustedTypesPolicy();
  await ready(); // force libsodium init (and exercise the vite CJS alias)
  const root = document.getElementById("app");
  if (!root) return;

  // Same-origin API + WS (CSP connect-src 'self'). No URL secrets.
  const baseUrl = window.location.origin;
  const wsOrigin = window.location.origin.replace(/^http/, "ws");

  // The userId + whether an identity exists come from the PRE-AUTH bootstrap probe
  // (GET /identity/bootstrap): the server resolves the user from the tailnet source
  // IP and reports whether that user already has a published identity. This is what
  // drives first-login vs returning-login AND obtains the wrapped blob a returning
  // login needs (the signing key is inside it — see session store). We fall back to
  // the server-rendered data attributes (or a fresh first-login) if the probe fails
  // for any reason — fail SAFE to first-login, never silently to a wrong account.
  // NO secret ever appears in the URL or storage; the probe only returns the
  // passphrase-encrypted blob (opaque without the passphrase).
  let userId = root.dataset.userId ?? "me";
  let hasIdentity = root.dataset.hasIdentity === "true";
  try {
    const probe = await ApiClient.bootstrapWrapped(baseUrl);
    userId = probe.userId;
    hasIdentity = probe.initialized === true;
  } catch {
    // Pre-auth probe failed (e.g. offline / rejected origin) — keep the data-attr
    // defaults; the login screen still works (first-login generates fresh keys, a
    // returning login re-attempts the bootstrap inside fetchWrapped()).
  }

  let bootstrap: LiveBootstrap;
  const rerender = () => mount();

  const session = new SessionStore({
    backendFactory: (identity) => bootstrap.buildBackend(identity),
  });

  bootstrap = new LiveBootstrap(baseUrl, wsOrigin, rerender);

  // Device-bound quick-unlock + stay-logged-in (the owner-approved at-rest model). Keys
  // are still memory-only in the session store; this store seals an at-rest COPY under a
  // NON-EXTRACTABLE WebCrypto device key in IndexedDB so a refresh-within-window resumes
  // with no prompt and a post-idle re-entry takes a short custom password. The passphrase
  // remains the master/recovery/cross-device secret (untouched). Construct it always (its
  // isSupported() gates the UI); on an unsupported browser the App falls back to the
  // classic passphrase-only flow.
  const deviceUnlock = new DeviceUnlockStore();

  // BOOT RESOLUTION (before mount): if an active session resumes, adopt it and start
  // unlocked ("resume"); else if a quick-unlock record exists, start on the custom-
  // password screen ("quick"); else the classic passphrase/first-login flow
  // ("passphrase"). Fail SAFE to "passphrase" on any error — never auto-resume the wrong
  // account, never block boot on IndexedDB.
  let bootMode: "resume" | "quick" | "passphrase" = "passphrase";
  if (hasIdentity && deviceUnlock.isSupported()) {
    try {
      const resumed = await deviceUnlock.tryResumeActiveSession();
      if (resumed && resumed.userId === userId) {
        // Adopt the resumed identity into the live session exactly like a passphrase
        // unlock (build the backend + run the Ed25519 handshake with the unlocked key).
        await session.resumeIdentity(userId, resumed);
        bootstrap.onUnlocked(resumed);
        bootMode = "resume";
      } else if (await deviceUnlock.hasQuickUnlock()) {
        bootMode = "quick";
      }
    } catch {
      // Resume/handshake failed (expired, wrong device, offline) — fall back. If a quick-
      // unlock record still exists, prefer the custom-password screen; else passphrase.
      try {
        bootMode = (await deviceUnlock.hasQuickUnlock()) ? "quick" : "passphrase";
      } catch {
        bootMode = "passphrase";
      }
    }
  }

  const buildDeps = (): AppDeps => ({
    session,
    userId,
    hasIdentity,
    deviceUnlock,
    bootMode,
    fetchWrapped: () => bootstrap.fetchWrapped(),
    // Stable delegating proxy (not a direct getContactsSafe() snapshot): a login
    // handler captured at the LOCKED render must still read the LIVE store that
    // onUnlocked builds mid-handler, so the roster appears right after unlock.
    contacts: bootstrap.contactsProxy(),
    refreshContacts: async () => {
      await bootstrap.getContacts().refresh();
    },
    conversations: bootstrap.conversationFactory(),
    blobClient: bootstrap.blobClientSafe(),
    downscale: defaultDownscale,
    presence: bootstrap.presence as PresenceMap,
    connected: bootstrap.connected,
    connectionStatus: bootstrap.liveStatus(),
    onUnlocked: (identity) => bootstrap.onUnlocked(identity),
    onLock: () => bootstrap.onLock(),
    // Let the host notify the UI after a late-peer contacts auto-refresh so the new
    // roster + active conversation re-sync without a manual reload (spec C3-safe:
    // refresh only first-pins; a changed key stays blocked).
    setContactsChangedHandler: (h) => bootstrap.setContactsChangedHandler(h),
    // Ephemeral typing indicator (never stored, no message content): the composer
    // emits a debounced "I am typing" signal; the host shows the other party typing.
    sendTyping: (contactId) => bootstrap.sendTyping(contactId),
    typingFor: (contactId) => bootstrap.typingFor(contactId),
    // Tell the bootstrap which conversation is on screen so a live message for it does
    // not raise a redundant OS notification while you are reading it.
    setActiveConversation: (cid) => bootstrap.setActiveConvId(cid),
  });

  function mount(): void {
    render(html`<${App} deps=${buildDeps()} />`, root!);
  }

  mount();
}

/**
 * Production downscale step (Canvas-backed). Injected into the image pipeline because
 * jsdom has no real Canvas. Decodes the original via createImageBitmap, draws it scaled
 * into an OffscreenCanvas, and re-encodes to the SAME raster mime. C3 — v1 produces ONLY
 * the full (downscaled) variant; the UI previews it via CSS (see app.ts integration note),
 * and the AttachmentRef/canonical encoding has no thumbnail slot.
 */
async function defaultDownscale(
  bytes: Uint8Array,
  mime: string,
): Promise<import("./media/image").DownscaleResult> {
  const blob = new Blob([bytes.slice().buffer], { type: mime });
  const bmp = await createImageBitmap(blob);
  try {
    const encode = async (maxDim: number) => {
      const scale = Math.min(1, maxDim / Math.max(bmp.width, bmp.height));
      const w = Math.max(1, Math.round(bmp.width * scale));
      const h = Math.max(1, Math.round(bmp.height * scale));
      const canvas = new OffscreenCanvas(w, h);
      const ctx = canvas.getContext("2d");
      if (!ctx) throw new Error("2d context unavailable");
      ctx.drawImage(bmp, 0, 0, w, h);
      const out = await canvas.convertToBlob({ type: mime });
      // Report the encoder's ACTUAL output mime, not the requested one: OffscreenCanvas
      // only encodes png/jpeg/webp, so a requested image/gif silently falls back to PNG.
      // Returning `out.type` keeps the AttachmentRef's (signed) mime matching the real
      // bytes — and still passes the raster allowlist (png is allowed). (An animated GIF
      // is flattened to a single PNG frame; honestly labelled rather than mislabelled.)
      return {
        bytes: new Uint8Array(await out.arrayBuffer()),
        width: w,
        height: h,
        mime: out.type || mime,
      };
    };
    return { full: await encode(1600) };
  } finally {
    // Always release the decoder, even if encode() throws (avoid an ImageBitmap leak).
    bmp.close();
  }
}

void main();
