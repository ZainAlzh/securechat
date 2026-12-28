// src/api/client.ts
//
// SecureChat REST client. Performs the Ed25519 challenge handshake, caches the
// session id, attaches the auth + CSRF headers, and exposes one typed method per
// spec §7 route. The crypto is delegated to the audited Phase 1 core; this layer
// never touches private keys beyond passing `signSec` to the libsodium signer.
//
// SECURITY (spec C1/H6/M5/M6):
//   * The in-memory Identity (incl. signSec) is held ONLY in this object's field
//     and NEVER written to localStorage/sessionStorage/IndexedDB/cookies.
//   * The session id is likewise memory-only.
//   * All wire base64 is base64url-no-padding via crypto/b64 (matches the server).
import { sodium } from "../crypto/sodium";
import { b64encode, b64decode } from "../crypto/b64";
import type {
  Identity,
  PublicBundle,
  WrappedKeys,
  Envelope,
} from "../crypto/types";

const SESSION_HEADER = "X-SecureChat-Session";
const CSRF_HEADER = "X-SecureChat";

/** Base error for any non-2xx HTTP response from the relay. */
export class HttpError extends Error {
  readonly status: number;
  readonly url: string;
  constructor(status: number, url: string, message?: string) {
    super(message ?? `HTTP ${status} for ${url}`);
    this.name = "HttpError";
    this.status = status;
    this.url = url;
  }
}

/** A 401/403 — surfaced as its own type so callers can re-auth / show "denied". */
export class AuthError extends HttpError {
  constructor(status: number, url: string, message?: string) {
    super(status, url, message ?? `auth failed (${status}) for ${url}`);
    this.name = "AuthError";
  }
}

// ----- typed response shapes (mirror the server's camelCase wire shapes) -----
export interface MeResponse {
  userId: string;
  role: string;
  initialized: boolean;
  keyChangePending: boolean;
}

export interface ContactsResponse {
  contacts: PublicBundle[];
}

/** One stored message row as the relay projects it (ciphertext only). */
export interface MessageRow {
  msgId: string;
  convId: string;
  senderId: string;
  senderKeyId: string;
  seq: number;
  createdAt: number;
  sealed: Record<string, string>;
  signature: string;
  hasAttachment: boolean;
}

export interface MessagesResponse {
  messages: MessageRow[];
}

export interface WsTicketResponse {
  ticket: string;
  expiresInSeconds?: number;
}

/**
 * The PRE-AUTH returning-login bootstrap response (GET /identity/bootstrap).
 *
 * Either the resolving user has no identity yet (`initialized:false` -> the client
 * shows first-login), or it carries that user's OWN passphrase-wrapped private-keys
 * blob (`initialized:true` + the WrappedKeys fields) so the client can unwrap the
 * signing key and THEN run the challenge handshake. The server derives the user
 * strictly from the tailnet source IP — never from anything the client sends — and
 * only ever returns the caller's own blob (useless without the passphrase).
 */
export type BootstrapResponse =
  | { userId: string; initialized: false }
  | ({ initialized: true } & WrappedKeys);

export interface ApiClientOptions {
  /** Injectable fetch (defaults to the global). Used to make the client testable. */
  fetchImpl?: typeof fetch;
}

interface RequestOptions {
  method?: string;
  body?: unknown;
  /** When true, do NOT trigger the auth handshake (used by the handshake itself). */
  skipAuth?: boolean;
  /** Internal: set on the one transparent post-401 retry to prevent a retry loop. */
  noRetry?: boolean;
  /** Raw query string already URL-encoded, e.g. "since=5". */
  query?: string;
}

const STATE_CHANGING = new Set(["POST", "PUT", "PATCH", "DELETE"]);

export class ApiClient {
  private readonly baseUrl: string;
  private readonly identity: Identity;
  private readonly fetchImpl: typeof fetch;
  /** Memory-only cached session id. Never persisted. */
  private sessionId: string | null = null;
  /** Coalesces concurrent authenticate() calls into one handshake. */
  private authInFlight: Promise<void> | null = null;

  constructor(baseUrl: string, identity: Identity, opts: ApiClientOptions = {}) {
    // Normalize: drop a trailing slash so path joins are unambiguous.
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.identity = identity;
    this.fetchImpl = opts.fetchImpl ?? globalThis.fetch.bind(globalThis);
  }

  /**
   * PRE-AUTH returning-login bootstrap (GET /identity/bootstrap). STATIC because it
   * runs BEFORE any Identity exists — it is what lets a reloaded / 2nd-device browser
   * obtain its passphrase-wrapped blob so it can unwrap the signing key and only THEN
   * authenticate (the chicken-and-egg the authed `getWrapped()` cannot solve).
   *
   * It sends NO session header (there is none yet) but DOES send the same-origin
   * signals the server's forced origin gate requires on this read: the X-SecureChat
   * custom header (a cross-site simple request cannot set it) + `credentials:"omit"`.
   * The browser supplies the exact Origin + Sec-Fetch-Site automatically. The server
   * derives the user from the tailnet source IP; we NEVER pass a userId.
   *
   * Returns the parsed BootstrapResponse on 200; throws AuthError on 401/403/429 (a
   * rejected origin / non-tailnet IP / rate limit) and HttpError on any other non-2xx.
   * No key material is touched here — only an opaque (passphrase-encrypted) blob.
   */
  static async bootstrapWrapped(
    baseUrl: string,
    opts: ApiClientOptions = {},
  ): Promise<BootstrapResponse> {
    const fetchImpl = opts.fetchImpl ?? globalThis.fetch.bind(globalThis);
    const base = baseUrl.replace(/\/+$/, "");
    const url = `${base}/identity/bootstrap`;
    const res = await fetchImpl(url, {
      method: "GET",
      // The server forces the state-changing origin gate on this pre-auth read, so
      // it requires the custom header even though this is a GET; a cross-site page
      // cannot set it. No session header exists yet (this is how we get one).
      headers: { [CSRF_HEADER]: "1" },
      credentials: "omit",
    });
    if (!res.ok) {
      const detail = await safeDetail(res);
      if (res.status === 401 || res.status === 403 || res.status === 429) {
        throw new AuthError(res.status, url, detail);
      }
      throw new HttpError(res.status, url, detail);
    }
    return (await res.json()) as BootstrapResponse;
  }

  /** True once a session id is cached (does not re-validate with the server). */
  isAuthenticated(): boolean {
    return this.sessionId !== null;
  }

  /**
   * Run the Ed25519 challenge handshake and cache the session id. Idempotent and
   * concurrency-safe: a session already cached short-circuits; concurrent callers
   * share one in-flight handshake.
   */
  async authenticate(): Promise<void> {
    if (this.sessionId !== null) return;
    if (this.authInFlight) return this.authInFlight;
    this.authInFlight = this.doHandshake().finally(() => {
      this.authInFlight = null;
    });
    return this.authInFlight;
  }

  private async doHandshake(): Promise<void> {
    // 1) Mint a challenge. /auth/challenge is the ONLY unauthenticated route, so it
    //    is sent without a session header (skipAuth) — but it IS state-changing, so
    //    it still carries the CSRF header.
    const challenge = await this.requestJson<{ sessionId: string; nonce: string }>(
      "/auth/challenge",
      { method: "POST", skipAuth: true },
    );
    // 2) Sign the RAW decoded nonce bytes with the in-memory Ed25519 secret key.
    const nonceBytes = b64decode(challenge.nonce);
    const signature = sodium().crypto_sign_detached(nonceBytes, this.identity.signSec);
    // 3) Verify under the just-minted session id. We must send the session header
    //    BEFORE it is cached, so this call carries it explicitly via sessionOverride.
    await this.requestJson<{ ok: true }>("/auth/verify", {
      method: "POST",
      skipAuth: true,
      body: {
        signature: b64encode(signature),
        signPub: b64encode(this.identity.signPub),
      },
      // verify needs the session header even though the session isn't cached yet,
      // so pass the just-minted id as a one-off override.
    }, challenge.sessionId);
    // 4) Cache only after a successful verify.
    this.sessionId = challenge.sessionId;
  }

  // ----- spec §7 typed routes ------------------------------------------------

  /** GET /me — who the server thinks we are + init/rotation state. */
  me(): Promise<MeResponse> {
    return this.requestJson<MeResponse>("/me");
  }

  /** POST /identity/init — publish the public bundle + wrapped private keys (once). */
  identityInit(bundle: PublicBundle, wrapped: WrappedKeys): Promise<{ ok: true }> {
    return this.requestJson<{ ok: true }>("/identity/init", {
      method: "POST",
      body: { bundle, wrapped },
    });
  }

  /** GET /identity/me/wrapped — pull the wrapped private keys for a roaming login. */
  getWrapped(): Promise<WrappedKeys> {
    return this.requestJson<WrappedKeys>("/identity/me/wrapped");
  }

  /** GET /contacts — the peers this account may message. */
  contacts(): Promise<ContactsResponse> {
    return this.requestJson<ContactsResponse>("/contacts");
  }

  /** GET /conversations/{convId}/messages?since=N. */
  getMessages(convId: string, since = 0): Promise<MessagesResponse> {
    return this.requestJson<MessagesResponse>(
      `/conversations/${encodeURIComponent(convId)}/messages`,
      { query: `since=${encodeURIComponent(String(since))}` },
    );
  }

  /** POST /conversations/{convId}/messages — relay one opaque envelope. */
  postMessage(convId: string, envelope: Envelope): Promise<{ ok: true }> {
    return this.requestJson<{ ok: true }>(
      `/conversations/${encodeURIComponent(convId)}/messages`,
      { method: "POST", body: { envelope } },
    );
  }

  /** POST /identity/rotate — old-key-signed key rotation (lands pending re-verify). */
  rotate(
    bundle: PublicBundle,
    wrapped: WrappedKeys,
    oldKeySignature: string,
  ): Promise<{ ok: true; status: string }> {
    return this.requestJson<{ ok: true; status: string }>("/identity/rotate", {
      method: "POST",
      body: { bundle, wrapped, oldKeySignature },
    });
  }

  /** POST /ws/ticket — mint a one-use, short-lived WebSocket auth ticket. */
  wsTicket(): Promise<WsTicketResponse> {
    return this.requestJson<WsTicketResponse>("/ws/ticket", { method: "POST" });
  }

  /**
   * POST /blobs — upload one OPAQUE encrypted blob (a ciphertext image variant)
   * for a conversation. The server sees only ciphertext; the per-file key/nonce
   * ride inside the sealed message payload (A4). Multipart `file` field +
   * `X-Conversation` header per the server contract (blobs.py). Returns the
   * relay-minted blobId.
   *
   * NOTE: this is the ONE place we use FormData instead of JSON, so we send it via
   * the dedicated `requestBytes` transport (the JSON helper would set
   * Content-Type: application/json and break the multipart boundary).
   */
  async uploadBlob(convId: string, ciphertext: Uint8Array): Promise<string> {
    const form = new FormData();
    // Opaque bytes; no filename is meaningful (the server ignores it — H7). We
    // copy into a fresh ArrayBuffer so the Blob never aliases a larger buffer.
    form.append(
      "file",
      new Blob([ciphertext.slice().buffer], { type: "application/octet-stream" }),
    );
    const res = await this.requestRaw(`/blobs`, {
      method: "POST",
      // Do NOT set Content-Type — the browser adds the multipart boundary.
      headers: { "X-Conversation": convId },
      body: form,
    });
    const data = (await res.json()) as { blobId: string };
    return data.blobId;
  }

  /**
   * GET /blobs/{blobId} — fetch one opaque blob's EXACT ciphertext bytes (the
   * server returns application/octet-stream). Caller decrypts + verifies the bound
   * hash via crypto/attachment (a swapped blob throws there — H7).
   */
  async fetchBlob(blobId: string): Promise<Uint8Array> {
    const res = await this.requestRaw(`/blobs/${encodeURIComponent(blobId)}`, {
      method: "GET",
    });
    return new Uint8Array(await res.arrayBuffer());
  }

  /**
   * Transport for NON-JSON bodies/responses (the blob store). Mirrors requestJson's
   * auth/session/CSRF + 401 self-heal, but neither serializes the body nor parses
   * the response as JSON. Returns the raw Response on success.
   */
  private async requestRaw(
    path: string,
    opts: {
      method: string;
      headers?: Record<string, string>;
      body?: BodyInit;
      noRetry?: boolean;
    },
  ): Promise<Response> {
    const method = opts.method.toUpperCase();
    if (this.sessionId === null) {
      await this.authenticate();
    }
    const headers: Record<string, string> = { ...(opts.headers ?? {}) };
    if (this.sessionId !== null) {
      headers[SESSION_HEADER] = this.sessionId;
    }
    if (STATE_CHANGING.has(method)) {
      headers[CSRF_HEADER] = "1";
    }

    const url = `${this.baseUrl}${path}`;
    const res = await this.fetchImpl(url, {
      method,
      headers,
      body: opts.body,
      credentials: "omit",
    });

    if (!res.ok) {
      const detail = await safeDetail(res);
      if (res.status === 401) {
        if (this.sessionId !== null) {
          this.sessionId = null;
          if (!opts.noRetry) {
            await this.authenticate();
            return this.requestRaw(path, { ...opts, noRetry: true });
          }
        }
        throw new AuthError(res.status, url, detail);
      }
      if (res.status === 403) {
        throw new AuthError(res.status, url, detail);
      }
      throw new HttpError(res.status, url, detail);
    }
    return res;
  }

  // ----- transport -----------------------------------------------------------

  /**
   * Make an authenticated JSON request. Lazily runs the handshake when no session
   * is cached (unless skipAuth). Adds the session header to every request and the
   * CSRF header to state-changing ones. Maps 401/403 -> AuthError, other non-2xx
   * -> HttpError. `sessionOverride` lets the handshake supply its session id before
   * it is cached.
   */
  private async requestJson<T>(
    path: string,
    opts: RequestOptions = {},
    sessionOverride?: string,
  ): Promise<T> {
    const method = (opts.method ?? "GET").toUpperCase();

    if (!opts.skipAuth && this.sessionId === null) {
      await this.authenticate();
    }

    const headers: Record<string, string> = {};
    const session = sessionOverride ?? this.sessionId;
    if (session !== null && session !== undefined) {
      headers[SESSION_HEADER] = session;
    }
    if (STATE_CHANGING.has(method)) {
      headers[CSRF_HEADER] = "1";
    }
    if (opts.body !== undefined) {
      headers["Content-Type"] = "application/json";
    }

    const query = opts.query ? `?${opts.query}` : "";
    const url = `${this.baseUrl}${path}${query}`;

    const res = await this.fetchImpl(url, {
      method,
      headers,
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
      // Cookies play no role (auth is the session header) — never send credentials.
      credentials: "omit",
    });

    if (!res.ok) {
      const detail = await safeDetail(res);
      if (res.status === 401) {
        // The session the server saw is dead (idle-expired / invalidated). Drop
        // our cached copy so the next request re-runs the handshake instead of
        // resending the dead id forever. Only clear OUR cached id — never the
        // one-off `sessionOverride` (that path belongs to the handshake itself).
        if (sessionOverride === undefined && this.sessionId !== null) {
          this.sessionId = null;
          if (!opts.skipAuth && !opts.noRetry) {
            await this.authenticate();
            return this.requestJson<T>(path, { ...opts, noRetry: true });
          }
        }
        throw new AuthError(res.status, url, detail);
      }
      if (res.status === 403) {
        // 403 is an authorization/CSRF rejection (not an expired session); do not clear
        // a valid session or retry the forbidden request.
        throw new AuthError(res.status, url, detail);
      }
      throw new HttpError(res.status, url, detail);
    }

    return (await res.json()) as T;
  }
}

/** Best-effort error detail extraction; never throws (a body read can fail). */
async function safeDetail(res: Response): Promise<string | undefined> {
  try {
    const data = (await res.json()) as { detail?: unknown };
    if (data && typeof data.detail === "string") return data.detail;
  } catch {
    /* ignore — fall through to the default message */
  }
  return undefined;
}
