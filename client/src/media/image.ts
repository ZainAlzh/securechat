// src/media/image.ts
//
// Task 3.5 — encrypted image attachments (spec A4, H7, L1).
//
// Outgoing: downscale a large image (Canvas — INJECTED, see below), encrypt the
// full (downscaled) bytes under a fresh per-file key/nonce (crypto/attachment),
// upload the single opaque ciphertext to the relay's POST /blobs, and return one
// AttachmentRef. The per-file key/nonce/hash live INSIDE the AttachmentRef so they
// travel inside the SEALED message payload (A4) — the relay only ever sees ciphertext.
//
// C3 (v1 carriage decision, lead): `AttachmentRef` has a SINGLE `blobId` and the signed
// canonical encoding (crypto/canonical) has NO thumbnail field, so a second "thumb" blob
// would have nowhere to live in the message payload — it was dead/orphan work (uploaded
// but never referenced). v1 therefore carries ONLY the full (downscaled) image; the UI
// renders a CSS-scaled preview from the decrypted full image. A separate encrypted
// thumbnail is a deferred optimization that would require an AttachmentRef schema change.
//
// Incoming: fetch the opaque ciphertext, decrypt it (crypto/attachment verifies
// the bound BLAKE2b hash and throws on a swap — H7), and hand it back as an object
// URL whose Blob type is restricted to the RASTER allowlist. revoke() releases the
// object URL; the UI calls it on unmount / lock.
//
// SECURITY (spec A4 / H7 / L1 / C1):
//   * Raster allowlist ONLY (image/jpeg|png|webp|gif). SVG / HTML / XML are refused
//     on BOTH the outgoing and incoming paths — an SVG can carry script, so it is
//     never encrypted, never uploaded, and never rendered (defence in depth even if
//     a sealed ref is tampered to claim image/svg+xml).
//   * The decrypted plaintext + per-file keys are MEMORY-ONLY: this module never
//     writes to localStorage/sessionStorage/IndexedDB/cookies. The only handle the
//     caller gets to the plaintext is a transient object URL it must revoke().
//   * jsdom has no real Canvas and an unreliable URL.createObjectURL, so the
//     Canvas/encode step and the object-URL factory are INJECTED — production passes
//     real implementations; tests pass deterministic mocks.

import {
  encryptAttachment,
  decryptAttachment,
} from "../crypto/attachment";
import type { AttachmentRef } from "../crypto/types";

/**
 * The ONLY image types this client will encrypt, upload, or render. Raster formats
 * only — an SVG (or any XML/HTML) can carry executable script, so it is never
 * allowed near an object URL or the DOM (spec H7).
 */
export const RASTER_MIME_ALLOWLIST: ReadonlySet<string> = new Set([
  "image/jpeg",
  "image/png",
  "image/webp",
  "image/gif",
]);

/** Thrown when a mime is outside the raster allowlist (fails closed). */
export class UnsupportedImageTypeError extends Error {
  readonly mime: string;
  constructor(mime: string) {
    super(`unsupported image type: ${mime} (raster only: jpeg/png/webp/gif)`);
    this.name = "UnsupportedImageTypeError";
    this.mime = mime;
  }
}

/** One rendered variant produced by the (injected) downscale/encode step. */
export interface ImageVariant {
  bytes: Uint8Array;
  width: number;
  height: number;
  /** The encoded raster mime (must be in the allowlist). */
  mime: string;
}

/** What the (injected, Canvas-backed) downscaler returns: the full (downscaled) variant
 *  ONLY (C3 — v1 carries no thumbnail; the AttachmentRef/canonical encoding has no slot). */
export interface DownscaleResult {
  full: ImageVariant;
}

/**
 * The subset of the Task 3.1 ApiClient this module needs. Uploads opaque
 * ciphertext to POST /blobs (returning the relay's blobId) and fetches it back.
 * Injected so the module is unit-testable without a live relay.
 */
export interface ImageBlobClient {
  uploadBlob(convId: string, ciphertext: Uint8Array): Promise<string>;
  fetchBlob(blobId: string): Promise<Uint8Array>;
}

export interface PrepareImageOptions {
  /** The original selected-file bytes. */
  bytes: Uint8Array;
  /** The original file's mime (validated against the raster allowlist). */
  mime: string;
  /** Conversation the attachment belongs to (e.g. "alice|bob"). */
  convId: string;
  /** Blob upload/fetch client (Task 3.1). */
  blobClient: ImageBlobClient;
  /**
   * Canvas-backed downscale step. INJECTED because jsdom has no real Canvas. Receives
   * the original bytes + mime; returns the full (downscaled) variant (C3 — full only).
   */
  downscale: (bytes: Uint8Array, mime: string) => Promise<DownscaleResult>;
}

/** Injectable object-URL factory (jsdom's is unreliable; tests mock it). */
export interface ObjectUrlFactory {
  createObjectURL: (blob: Blob) => string;
  revokeObjectURL: (url: string) => void;
}

/** A decrypted, renderable image handle. The UI MUST call revoke() to free it. */
export interface LoadedImage {
  /** A `blob:` object URL for an <img src>. */
  url: string;
  /** The restricted raster mime the Blob was built with. */
  mime: string;
  width: number;
  height: number;
  /** Releases the object URL. Idempotent (safe to call on every unmount/lock). */
  revoke: () => void;
}

function assertRaster(mime: string): void {
  if (!RASTER_MIME_ALLOWLIST.has(mime)) {
    throw new UnsupportedImageTypeError(mime);
  }
}

/**
 * Encrypt one variant and upload its ciphertext, returning a self-contained
 * AttachmentRef (the per-file key/nonce/hash are the real secrets — they ride
 * inside the sealed payload, never on the wire to the relay).
 */
async function sealAndUpload(
  variant: ImageVariant,
  convId: string,
  blobClient: ImageBlobClient,
): Promise<AttachmentRef> {
  assertRaster(variant.mime); // belt-and-suspenders: encoder must stay raster.
  const enc = encryptAttachment(variant.bytes);
  const blobId = await blobClient.uploadBlob(convId, enc.ciphertext);
  return {
    blobId,
    key: enc.key,
    nonce: enc.nonce,
    hash: enc.hash,
    size: enc.size,
    mime: variant.mime,
    width: variant.width,
    height: variant.height,
  };
}

/**
 * Outgoing path: validate the mime, downscale (injected Canvas step), encrypt the full
 * (downscaled) variant under a fresh key/nonce, upload its single ciphertext, and return
 * ONE AttachmentRef. The caller puts it into the message payload so the secrets travel
 * E2EE (A4). C3 — v1 carries no thumbnail (the AttachmentRef/canonical encoding has no
 * slot, so a second blob would be orphan/dead work); the UI CSS-scales the full image.
 */
export async function prepareImageAttachment(
  opts: PrepareImageOptions,
): Promise<AttachmentRef> {
  // Refuse svg/html/etc. BEFORE we ever touch the Canvas or the relay (H7).
  assertRaster(opts.mime);

  const { full } = await opts.downscale(opts.bytes, opts.mime);

  // Encode step must remain within the raster allowlist (defence in depth).
  assertRaster(full.mime);

  // Encrypt + upload the full variant under its own random per-file key + nonce
  // (never reused — crypto core).
  return sealAndUpload(full, opts.convId, opts.blobClient);
}

/**
 * Incoming path: fetch the opaque ciphertext, decrypt it (the bound hash check in
 * decryptAttachment throws on a swap/tamper — H7), re-validate the mime against the
 * raster allowlist (defence in depth — the ref's mime came from inside a sealed
 * payload but we still never build an SVG/HTML object URL), and return a renderable
 * object URL + a revoke().
 *
 * The decrypted bytes exist ONLY inside the returned Blob/object URL (memory-only,
 * C1); revoke() releases that handle.
 */
export async function loadImageAttachment(
  ref: AttachmentRef,
  blobClient: ImageBlobClient,
  urls: ObjectUrlFactory = {
    createObjectURL: (b) => URL.createObjectURL(b),
    revokeObjectURL: (u) => URL.revokeObjectURL(u),
  },
): Promise<LoadedImage> {
  // Refuse a dangerous mime BEFORE decrypting / building any object URL (H7).
  assertRaster(ref.mime);

  const ciphertext = await blobClient.fetchBlob(ref.blobId);
  // Verifies the bound BLAKE2b hash first, then authenticated-decrypts. Throws on
  // any mismatch (a swapped blob) — fail closed.
  const plaintext = decryptAttachment(ciphertext, ref.key, ref.nonce, ref.hash);

  // Build the Blob with the restricted raster mime — never the raw/unknown type.
  // `.slice()` over a fresh ArrayBuffer avoids handing the Blob a view that aliases
  // a larger backing buffer.
  const blob = new Blob([plaintext.slice().buffer], { type: ref.mime });
  const url = urls.createObjectURL(blob);

  let revoked = false;
  const revoke = () => {
    if (revoked) return; // idempotent — no double-free
    revoked = true;
    urls.revokeObjectURL(url);
  };

  return { url, mime: ref.mime, width: ref.width, height: ref.height, revoke };
}
