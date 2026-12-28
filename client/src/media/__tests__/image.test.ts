// src/media/__tests__/image.test.ts
//
// Task 3.5 — encrypted image attachments (spec A4, H7, L1).
//
// jsdom has NO real Canvas and an unreliable URL.createObjectURL, so the
// Canvas/encode + object-URL steps are INJECTED and mocked here. We exercise:
//   * the encrypt -> upload -> fetch -> decrypt round-trip returns the ORIGINAL bytes,
//   * a swapped / tampered blob is REJECTED (bound-hash mismatch, fail closed),
//   * an svg / html mime is REFUSED outright (raster allowlist only — H7),
//   * the per-file key/nonce/hash live in the returned AttachmentRef (they travel
//     INSIDE the sealed payload — A4 — never on the wire to the relay),
//   * revoke() releases the object URL (the UI calls it on unmount/lock).
//
// C3 (v1 carriage decision): the AttachmentRef schema + the signed canonical encoding
// have a SINGLE blobId and NO thumbnail field, so v1 carries ONLY the full (downscaled)
// image — there is no second "thumb" blob. `prepareImageAttachment` uploads exactly ONE
// ciphertext and returns ONE AttachmentRef; the UI renders a CSS-scaled preview from the
// decrypted full image. These tests assert that single-ref shape.
import { describe, it, expect, vi, beforeEach } from "vitest";
import { ready } from "../../crypto/sodium";
import { b64decode } from "../../crypto/b64";
import { decryptAttachment } from "../../crypto/attachment";
import {
  prepareImageAttachment,
  loadImageAttachment,
  RASTER_MIME_ALLOWLIST,
  UnsupportedImageTypeError,
  type DownscaleResult,
  type ImageBlobClient,
} from "../image";
import type { AttachmentRef } from "../../crypto/types";

const CONV = "alice|bob";

/** A tiny in-memory blob relay standing in for the 3.1 ApiClient blob methods. */
function makeBlobClient() {
  const store = new Map<string, Uint8Array>();
  let n = 0;
  const uploads: Array<{ convId: string; bytes: Uint8Array }> = [];
  const client: ImageBlobClient = {
    async uploadBlob(convId, ciphertext) {
      // The relay only ever sees opaque ciphertext.
      const blobId = `blob-${n++}`;
      store.set(blobId, ciphertext.slice());
      uploads.push({ convId, bytes: ciphertext.slice() });
      return blobId;
    },
    async fetchBlob(blobId) {
      const v = store.get(blobId);
      if (!v) throw new Error(`no blob ${blobId}`);
      return v.slice();
    },
  };
  return { client, store, uploads };
}

/** A mock Canvas/encode step: returns deterministic "downscaled" full bytes (C3: full only). */
function makeDownscale(): {
  fn: (bytes: Uint8Array, mime: string) => Promise<DownscaleResult>;
  full: Uint8Array;
} {
  const full = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
  const fn = vi.fn(async (_bytes: Uint8Array, mime: string): Promise<DownscaleResult> => ({
    full: { bytes: full, width: 1600, height: 1200, mime },
  }));
  return { fn, full };
}

describe("image attachments (Task 3.5)", () => {
  beforeEach(async () => {
    await ready();
  });

  it("round-trips: encrypt -> upload (full ONLY) -> fetch -> decrypt returns original bytes", async () => {
    const { client, store, uploads } = makeBlobClient();
    const { fn: downscale, full } = makeDownscale();
    const raw = new Uint8Array([42, 42, 42, 42]);

    const out = await prepareImageAttachment({
      bytes: raw,
      mime: "image/jpeg",
      convId: CONV,
      blobClient: client,
      downscale,
    });

    // C3: exactly ONE blob uploaded (the full image) — no orphan thumbnail.
    expect(uploads.length).toBe(1);
    expect(store.size).toBe(1);
    // C3: prepareImageAttachment returns a SINGLE AttachmentRef (not {full, thumb}).
    expect(out.blobId).toBeTypeOf("string");
    expect(out.mime).toBe("image/jpeg");
    expect(out.width).toBe(1600);
    expect(out.height).toBe(1200);
    // No `thumb` field exists anymore.
    expect((out as unknown as Record<string, unknown>).thumb).toBeUndefined();
    expect((out as unknown as Record<string, unknown>).full).toBeUndefined();

    // The wire bytes are NOT the plaintext (encrypted).
    for (const up of uploads) {
      expect(Array.from(up.bytes)).not.toEqual(Array.from(full));
    }

    // Decrypt the full blob using the secrets from the AttachmentRef -> original full bytes.
    const fullCipher = await client.fetchBlob(out.blobId);
    const dec = decryptAttachment(fullCipher, out.key, out.nonce, out.hash);
    expect(Array.from(dec)).toEqual(Array.from(full));
  });

  it("loadImageAttachment fetches + decrypts + builds a restricted-mime object URL with revoke()", async () => {
    const { client } = makeBlobClient();
    const { fn: downscale, full } = makeDownscale();
    const out = await prepareImageAttachment({
      bytes: new Uint8Array([1]),
      mime: "image/png",
      convId: CONV,
      blobClient: client,
      downscale,
    });

    const created: Array<{ mime: string; size: number }> = [];
    const revoked: string[] = [];
    const createObjectURL = vi.fn((blob: Blob) => {
      created.push({ mime: blob.type, size: blob.size });
      return "blob:mock-url";
    });
    const revokeObjectURL = vi.fn((url: string) => {
      revoked.push(url);
    });

    const loaded = await loadImageAttachment(out, client, {
      createObjectURL,
      revokeObjectURL,
    });

    expect(loaded.url).toBe("blob:mock-url");
    expect(loaded.mime).toBe("image/png");
    // The object URL is built from a Blob whose type is the restricted raster mime.
    expect(created[0]?.mime).toBe("image/png");
    expect(created[0]?.size).toBe(full.length);

    loaded.revoke();
    expect(revoked).toEqual(["blob:mock-url"]);
    // Idempotent: a second revoke is a no-op (no double-free).
    loaded.revoke();
    expect(revoked.length).toBe(1);
  });

  it("rejects a swapped / tampered blob (bound-hash mismatch, fail closed)", async () => {
    const { client, store } = makeBlobClient();
    const { fn: downscale } = makeDownscale();
    const out = await prepareImageAttachment({
      bytes: new Uint8Array([7]),
      mime: "image/webp",
      convId: CONV,
      blobClient: client,
      downscale,
    });

    // Attacker swaps the stored ciphertext for someone else's blob.
    store.set(out.blobId, new Uint8Array([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]));

    await expect(
      loadImageAttachment(out, client, {
        createObjectURL: () => "blob:x",
        revokeObjectURL: () => {},
      }),
    ).rejects.toThrow();
  });

  it("refuses an svg / html mime on the OUTGOING path (raster allowlist only — H7)", async () => {
    const { client } = makeBlobClient();
    const { fn: downscale } = makeDownscale();
    for (const bad of ["image/svg+xml", "text/html", "application/xml", "image/svg"]) {
      await expect(
        prepareImageAttachment({
          bytes: new Uint8Array([1]),
          mime: bad,
          convId: CONV,
          blobClient: client,
          downscale,
        }),
      ).rejects.toThrow(UnsupportedImageTypeError);
    }
  });

  it("refuses a non-raster mime on the INCOMING path even if the ref claims it (defence in depth)", async () => {
    const { client } = makeBlobClient();
    const { fn: downscale } = makeDownscale();
    const out = await prepareImageAttachment({
      bytes: new Uint8Array([1]),
      mime: "image/gif",
      convId: CONV,
      blobClient: client,
      downscale,
    });
    // Tamper the ref's mime to a dangerous type (it travels inside the sealed
    // payload, but the renderer must STILL refuse it).
    const evil: AttachmentRef = { ...out, mime: "image/svg+xml" };
    await expect(
      loadImageAttachment(evil, client, {
        createObjectURL: () => "blob:x",
        revokeObjectURL: () => {},
      }),
    ).rejects.toThrow(UnsupportedImageTypeError);
  });

  it("exposes the raster allowlist and excludes svg/html", () => {
    expect(RASTER_MIME_ALLOWLIST.has("image/jpeg")).toBe(true);
    expect(RASTER_MIME_ALLOWLIST.has("image/png")).toBe(true);
    expect(RASTER_MIME_ALLOWLIST.has("image/webp")).toBe(true);
    expect(RASTER_MIME_ALLOWLIST.has("image/gif")).toBe(true);
    expect(RASTER_MIME_ALLOWLIST.has("image/svg+xml")).toBe(false);
    expect(RASTER_MIME_ALLOWLIST.has("text/html")).toBe(false);
  });
});
