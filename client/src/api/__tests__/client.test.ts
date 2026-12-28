// src/api/__tests__/client.test.ts
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { ready, sodium } from "../../crypto/sodium";
import { generateIdentity } from "../../crypto/identity";
import { b64encode, b64decode } from "../../crypto/b64";
import { ApiClient, AuthError, HttpError } from "../client";
import type { Identity } from "../../crypto/types";

const BASE = "https://chat.example.ts.net";

interface FetchCall {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: unknown;
}

/** A scripted fetch mock: each entry is matched by (method, path-suffix). */
function makeFetch(
  routes: Array<{
    method: string;
    match: string;
    status?: number;
    json?: unknown;
  }>,
) {
  const calls: FetchCall[] = [];
  const fn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = (init?.method ?? "GET").toUpperCase();
    const headers: Record<string, string> = {};
    if (init?.headers) {
      for (const [k, v] of Object.entries(init.headers as Record<string, string>)) {
        headers[k] = v;
      }
    }
    let body: unknown = null;
    if (typeof init?.body === "string") {
      try {
        body = JSON.parse(init.body);
      } catch {
        body = init.body;
      }
    }
    calls.push({ url, method, headers, body });
    const route = routes.find(
      (r) => r.method === method && url.endsWith(r.match),
    );
    if (!route) {
      throw new Error(`no route for ${method} ${url}`);
    }
    const status = route.status ?? 200;
    return {
      ok: status >= 200 && status < 300,
      status,
      json: async () => route.json ?? {},
      text: async () => JSON.stringify(route.json ?? {}),
    } as unknown as Response;
  });
  return { fn, calls };
}

describe("ApiClient", () => {
  let id: Identity;

  beforeEach(async () => {
    await ready();
    id = generateIdentity("alice");
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("performs the Ed25519 challenge handshake with a correct detached signature", async () => {
    const nonceBytes = sodium().randombytes_buf(32);
    const nonceB64 = b64encode(nonceBytes);
    const { fn, calls } = makeFetch([
      { method: "POST", match: "/auth/challenge", json: { sessionId: "sess-1", nonce: nonceB64 } },
      { method: "POST", match: "/auth/verify", json: { ok: true } },
    ]);

    const client = new ApiClient(BASE, id, { fetchImpl: fn as unknown as typeof fetch });
    await client.authenticate();

    // challenge first, then verify
    expect(calls[0]?.method).toBe("POST");
    expect(calls[0]?.url.endsWith("/auth/challenge")).toBe(true);

    const verify = calls[1]!;
    expect(verify.url.endsWith("/auth/verify")).toBe(true);
    // session header carried on verify
    expect(verify.headers["X-SecureChat-Session"]).toBe("sess-1");
    // CSRF header on a state-changing request
    expect(verify.headers["X-SecureChat"]).toBe("1");

    const vbody = verify.body as { signature: string; signPub: string };
    // signPub matches our identity
    expect(vbody.signPub).toBe(b64encode(id.signPub));
    // the signature verifies against the RAW decoded nonce bytes + our signPub
    const sig = b64decode(vbody.signature);
    const ok = sodium().crypto_sign_verify_detached(sig, nonceBytes, id.signPub);
    expect(ok).toBe(true);
  });

  it("adds the session header to every request and X-SecureChat only to state-changing ones", async () => {
    const nonceB64 = b64encode(sodium().randombytes_buf(32));
    const { fn, calls } = makeFetch([
      { method: "POST", match: "/auth/challenge", json: { sessionId: "sess-2", nonce: nonceB64 } },
      { method: "POST", match: "/auth/verify", json: { ok: true } },
      { method: "GET", match: "/me", json: { userId: "alice", role: "owner", initialized: true, keyChangePending: false } },
      { method: "GET", match: "/contacts", json: { contacts: [] } },
    ]);
    const client = new ApiClient(BASE, id, { fetchImpl: fn as unknown as typeof fetch });

    await client.me();
    await client.contacts();

    const meCall = calls.find((c) => c.url.endsWith("/me"))!;
    expect(meCall.headers["X-SecureChat-Session"]).toBe("sess-2");
    // a GET is NOT state-changing -> no CSRF header
    expect(meCall.headers["X-SecureChat"]).toBeUndefined();
  });

  it("authenticates once and reuses the cached session", async () => {
    const nonceB64 = b64encode(sodium().randombytes_buf(32));
    const { fn, calls } = makeFetch([
      { method: "POST", match: "/auth/challenge", json: { sessionId: "sess-3", nonce: nonceB64 } },
      { method: "POST", match: "/auth/verify", json: { ok: true } },
      { method: "GET", match: "/me", json: { userId: "alice" } },
    ]);
    const client = new ApiClient(BASE, id, { fetchImpl: fn as unknown as typeof fetch });
    await client.me();
    await client.me();
    const challenges = calls.filter((c) => c.url.endsWith("/auth/challenge"));
    expect(challenges.length).toBe(1);
  });

  it("surfaces a 403 as a typed AuthError", async () => {
    const nonceB64 = b64encode(sodium().randombytes_buf(32));
    const { fn } = makeFetch([
      { method: "POST", match: "/auth/challenge", json: { sessionId: "sess-4", nonce: nonceB64 } },
      { method: "POST", match: "/auth/verify", json: { ok: true } },
      { method: "GET", match: "/contacts", status: 403, json: { detail: "forbidden" } },
    ]);
    const client = new ApiClient(BASE, id, { fetchImpl: fn as unknown as typeof fetch });
    await expect(client.contacts()).rejects.toBeInstanceOf(AuthError);
  });

  it("surfaces a 401 during the handshake as an AuthError", async () => {
    const nonceB64 = b64encode(sodium().randombytes_buf(32));
    const { fn } = makeFetch([
      { method: "POST", match: "/auth/challenge", json: { sessionId: "sess-5", nonce: nonceB64 } },
      { method: "POST", match: "/auth/verify", status: 401, json: { detail: "unauthorized" } },
    ]);
    const client = new ApiClient(BASE, id, { fetchImpl: fn as unknown as typeof fetch });
    await expect(client.authenticate()).rejects.toBeInstanceOf(AuthError);
  });

  it("clears the cached session on a 401 so the next call re-runs the handshake", async () => {
    // The server idle-expires sessions and returns 401. A long-lived browser
    // client must NOT keep resending the dead session id forever.
    const nonceB64 = b64encode(sodium().randombytes_buf(32));
    let contactsHit = 0;
    const calls: FetchCall[] = [];
    const fn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = (init?.method ?? "GET").toUpperCase();
      const headers: Record<string, string> = {};
      if (init?.headers) {
        for (const [k, v] of Object.entries(init.headers as Record<string, string>)) {
          headers[k] = v;
        }
      }
      let body: unknown = null;
      if (typeof init?.body === "string") {
        try { body = JSON.parse(init.body); } catch { body = init.body; }
      }
      calls.push({ url, method, headers, body });
      const resp = (status: number, json: unknown) =>
        ({ ok: status >= 200 && status < 300, status, json: async () => json, text: async () => JSON.stringify(json) }) as unknown as Response;
      if (url.endsWith("/auth/challenge")) {
        // hand out a distinct session id per handshake so we can prove re-auth
        return resp(200, { sessionId: contactsHit === 0 ? "sess-dead" : "sess-fresh", nonce: nonceB64 });
      }
      if (url.endsWith("/auth/verify")) return resp(200, { ok: true });
      if (url.endsWith("/contacts")) {
        contactsHit += 1;
        // first authed contacts call: the session has expired -> 401 (and the
        // transparent retry following it must ALSO 401 so the error surfaces)
        if (contactsHit <= 2) return resp(401, { detail: "session expired" });
        return resp(200, { contacts: [] });
      }
      throw new Error(`no route for ${method} ${url}`);
    });

    const client = new ApiClient(BASE, id, { fetchImpl: fn as unknown as typeof fetch });
    // First call: authenticates (sess-dead) -> contacts 401 -> self-heal clears
    // the session, re-handshakes, retries contacts ONCE; that retry also 401s
    // (server still rejecting), so the AuthError surfaces.
    await expect(client.contacts()).rejects.toBeInstanceOf(AuthError);
    // the dead session must be cleared (the retry's 401 clears it too)
    expect(client.isAuthenticated()).toBe(false);

    // a fresh call must re-run the full handshake and succeed
    const res = await client.contacts();
    expect(res.contacts).toEqual([]);
    // the successful contacts call carried a fresh session id, never the dead one
    const okContacts = calls.filter((c) => c.url.endsWith("/contacts")).at(-1)!;
    expect(okContacts.headers["X-SecureChat-Session"]).toBe("sess-fresh");
    // every handshake after the dead one was forced by clearing the cached session;
    // critically the count keeps growing (the client never gets stuck on a dead id)
    const challenges = calls.filter((c) => c.url.endsWith("/auth/challenge"));
    expect(challenges.length).toBeGreaterThanOrEqual(2);
  });

  it("transparently re-handshakes and retries once when a cached session 401s", async () => {
    // A single idle-expiry 401 on an otherwise valid request should self-heal:
    // clear the dead session, re-handshake, retry the original request once.
    const nonceB64 = b64encode(sodium().randombytes_buf(32));
    let meHit = 0;
    const calls: FetchCall[] = [];
    const fn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = (init?.method ?? "GET").toUpperCase();
      const headers: Record<string, string> = {};
      if (init?.headers) {
        for (const [k, v] of Object.entries(init.headers as Record<string, string>)) {
          headers[k] = v;
        }
      }
      calls.push({ url, method, headers, body: null });
      const resp = (status: number, json: unknown) =>
        ({ ok: status >= 200 && status < 300, status, json: async () => json, text: async () => JSON.stringify(json) }) as unknown as Response;
      if (url.endsWith("/auth/challenge")) return resp(200, { sessionId: meHit === 0 ? "sess-a" : "sess-b", nonce: nonceB64 });
      if (url.endsWith("/auth/verify")) return resp(200, { ok: true });
      if (url.endsWith("/me")) {
        meHit += 1;
        if (meHit === 1) return resp(401, { detail: "expired" }); // first try: dead session
        return resp(200, { userId: "alice", role: "owner", initialized: true, keyChangePending: false });
      }
      throw new Error(`no route for ${method} ${url}`);
    });

    const client = new ApiClient(BASE, id, { fetchImpl: fn as unknown as typeof fetch });
    const me = await client.me(); // should self-heal, not throw
    expect(me.userId).toBe("alice");
    const challenges = calls.filter((c) => c.url.endsWith("/auth/challenge"));
    expect(challenges.length).toBe(2); // initial + transparent re-handshake
    const meCalls = calls.filter((c) => c.url.endsWith("/me"));
    expect(meCalls.length).toBe(2); // first 401, then retried after re-auth
    expect(meCalls.at(-1)!.headers["X-SecureChat-Session"]).toBe("sess-b");
  });

  it("surfaces a non-auth error status as a typed HttpError", async () => {
    const nonceB64 = b64encode(sodium().randombytes_buf(32));
    const { fn } = makeFetch([
      { method: "POST", match: "/auth/challenge", json: { sessionId: "sess-6", nonce: nonceB64 } },
      { method: "POST", match: "/auth/verify", json: { ok: true } },
      { method: "GET", match: "/contacts", status: 500, json: { detail: "boom" } },
    ]);
    const client = new ApiClient(BASE, id, { fetchImpl: fn as unknown as typeof fetch });
    await expect(client.contacts()).rejects.toBeInstanceOf(HttpError);
  });

  it("posts a message to the conversation route with the envelope body + CSRF header", async () => {
    const nonceB64 = b64encode(sodium().randombytes_buf(32));
    const { fn, calls } = makeFetch([
      { method: "POST", match: "/auth/challenge", json: { sessionId: "sess-7", nonce: nonceB64 } },
      { method: "POST", match: "/auth/verify", json: { ok: true } },
      { method: "POST", match: "/conversations/alice%7Cbob/messages", json: { ok: true } },
    ]);
    const client = new ApiClient(BASE, id, { fetchImpl: fn as unknown as typeof fetch });
    const envelope = {
      v: 1, convId: "alice|bob", msgId: "m1", senderId: "alice",
      senderKeyId: "k", seq: 1, sealed: { alice: "x", bob: "y" }, signature: "s",
    };
    await client.postMessage("alice|bob", envelope as never);
    const post = calls.find((c) => c.url.includes("/messages"))!;
    expect(post.method).toBe("POST");
    expect(post.headers["X-SecureChat"]).toBe("1");
    expect((post.body as { envelope: unknown }).envelope).toEqual(envelope);
    // convId is URL-encoded in the path (the pipe must be escaped)
    expect(post.url).toContain("alice%7Cbob");
  });

  it("getMessages passes the since cursor as a query param", async () => {
    const nonceB64 = b64encode(sodium().randombytes_buf(32));
    const { fn, calls } = makeFetch([
      { method: "POST", match: "/auth/challenge", json: { sessionId: "sess-8", nonce: nonceB64 } },
      { method: "POST", match: "/auth/verify", json: { ok: true } },
      { method: "GET", match: "/conversations/alice%7Cbob/messages?since=5", json: { messages: [] } },
    ]);
    const client = new ApiClient(BASE, id, { fetchImpl: fn as unknown as typeof fetch });
    const res = await client.getMessages("alice|bob", 5);
    expect(res.messages).toEqual([]);
    const get = calls.find((c) => c.url.includes("/messages"))!;
    expect(get.url).toContain("since=5");
  });

  it("mints a WS ticket via POST /ws/ticket", async () => {
    const nonceB64 = b64encode(sodium().randombytes_buf(32));
    const { fn, calls } = makeFetch([
      { method: "POST", match: "/auth/challenge", json: { sessionId: "sess-9", nonce: nonceB64 } },
      { method: "POST", match: "/auth/verify", json: { ok: true } },
      { method: "POST", match: "/ws/ticket", json: { ticket: "tkt-1", expiresInSeconds: 30 } },
    ]);
    const client = new ApiClient(BASE, id, { fetchImpl: fn as unknown as typeof fetch });
    const t = await client.wsTicket();
    expect(t.ticket).toBe("tkt-1");
    const call = calls.find((c) => c.url.endsWith("/ws/ticket"))!;
    expect(call.headers["X-SecureChat"]).toBe("1");
  });

  it("never persists the identity secret keys to web storage", async () => {
    const nonceB64 = b64encode(sodium().randombytes_buf(32));
    const { fn } = makeFetch([
      { method: "POST", match: "/auth/challenge", json: { sessionId: "sess-10", nonce: nonceB64 } },
      { method: "POST", match: "/auth/verify", json: { ok: true } },
    ]);
    const client = new ApiClient(BASE, id, { fetchImpl: fn as unknown as typeof fetch });
    await client.authenticate();
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
    const dump = JSON.stringify({ ...localStorage });
    expect(dump).not.toContain(b64encode(id.signSec));
  });

  it("uploadBlob POSTs multipart to /blobs with the conv header + CSRF, returns blobId", async () => {
    const nonceB64 = b64encode(sodium().randombytes_buf(32));
    const seen: { headers: Record<string, string>; body: unknown; method: string; url: string } = {
      headers: {},
      body: null,
      method: "",
      url: "",
    };
    const fn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = (init?.method ?? "GET").toUpperCase();
      const headers: Record<string, string> = {};
      if (init?.headers) {
        for (const [k, v] of Object.entries(init.headers as Record<string, string>)) headers[k] = v;
      }
      if (url.endsWith("/auth/challenge")) {
        return { ok: true, status: 200, json: async () => ({ sessionId: "sess-b", nonce: nonceB64 }) } as unknown as Response;
      }
      if (url.endsWith("/auth/verify")) {
        return { ok: true, status: 200, json: async () => ({ ok: true }) } as unknown as Response;
      }
      if (url.endsWith("/blobs") && method === "POST") {
        seen.headers = headers;
        seen.body = init?.body;
        seen.method = method;
        seen.url = url;
        return { ok: true, status: 200, json: async () => ({ blobId: "blob-xyz" }) } as unknown as Response;
      }
      throw new Error(`no route for ${method} ${url}`);
    });
    const client = new ApiClient(BASE, id, { fetchImpl: fn as unknown as typeof fetch });
    const blobId = await client.uploadBlob("alice|bob", new Uint8Array([5, 6, 7]));
    expect(blobId).toBe("blob-xyz");
    expect(seen.url.endsWith("/blobs")).toBe(true);
    expect(seen.headers["X-Conversation"]).toBe("alice|bob");
    expect(seen.headers["X-SecureChat"]).toBe("1"); // state-changing CSRF header
    expect(seen.headers["X-SecureChat-Session"]).toBe("sess-b");
    // FormData body — the browser sets the multipart boundary; we MUST NOT set it.
    expect(seen.body).toBeInstanceOf(FormData);
    expect(seen.headers["Content-Type"]).toBeUndefined();
  });

  it("fetchBlob GETs /blobs/{id} and returns the raw ciphertext bytes", async () => {
    const nonceB64 = b64encode(sodium().randombytes_buf(32));
    const cipher = new Uint8Array([9, 8, 7, 6]);
    const fn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = (init?.method ?? "GET").toUpperCase();
      if (url.endsWith("/auth/challenge")) {
        return { ok: true, status: 200, json: async () => ({ sessionId: "sess-c", nonce: nonceB64 }) } as unknown as Response;
      }
      if (url.endsWith("/auth/verify")) {
        return { ok: true, status: 200, json: async () => ({ ok: true }) } as unknown as Response;
      }
      if (url.includes("/blobs/") && method === "GET") {
        return {
          ok: true,
          status: 200,
          arrayBuffer: async () => cipher.slice().buffer,
        } as unknown as Response;
      }
      throw new Error(`no route for ${method} ${url}`);
    });
    const client = new ApiClient(BASE, id, { fetchImpl: fn as unknown as typeof fetch });
    const out = await client.fetchBlob("blob-xyz");
    expect(Array.from(out)).toEqual([9, 8, 7, 6]);
  });

  it("fetchBlob surfaces a 403 as AuthError (membership denied)", async () => {
    const nonceB64 = b64encode(sodium().randombytes_buf(32));
    let n = 0;
    const fn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = (init?.method ?? "GET").toUpperCase();
      if (url.endsWith("/auth/challenge")) {
        return { ok: true, status: 200, json: async () => ({ sessionId: `sess-d${n++}`, nonce: nonceB64 }) } as unknown as Response;
      }
      if (url.endsWith("/auth/verify")) {
        return { ok: true, status: 200, json: async () => ({ ok: true }) } as unknown as Response;
      }
      if (url.includes("/blobs/") && method === "GET") {
        return { ok: false, status: 403, json: async () => ({ detail: "forbidden" }) } as unknown as Response;
      }
      throw new Error(`no route for ${method} ${url}`);
    });
    const client = new ApiClient(BASE, id, { fetchImpl: fn as unknown as typeof fetch });
    await expect(client.fetchBlob("blob-nope")).rejects.toBeInstanceOf(AuthError);
  });

  // ----- PRE-AUTH returning-login bootstrap (static) -------------------------
  describe("bootstrapWrapped (pre-auth)", () => {
    it("GETs /identity/bootstrap with NO session header but the X-SecureChat header + credentials omit", async () => {
      let seen: { url: string; method: string; headers: Record<string, string>; credentials?: string } | null = null;
      const fn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        seen = {
          url: String(input),
          method: (init?.method ?? "GET").toUpperCase(),
          headers: { ...(init?.headers as Record<string, string>) },
          credentials: init?.credentials,
        };
        return {
          ok: true,
          status: 200,
          json: async () => ({
            userId: "alice",
            initialized: true,
            kdfSalt: "salt",
            kdfOps: 2,
            kdfMem: 1024,
            kdfAlg: 2,
            nonce: "nonce",
            ciphertext: "ct",
          }),
          text: async () => "{}",
        } as unknown as Response;
      });
      const res = await ApiClient.bootstrapWrapped(BASE, { fetchImpl: fn as unknown as typeof fetch });
      expect(res.initialized).toBe(true);
      if (res.initialized) {
        expect(res.userId).toBe("alice");
        expect(res.ciphertext).toBe("ct");
      }
      expect(seen!.method).toBe("GET");
      expect(seen!.url).toBe(`${BASE}/identity/bootstrap`);
      expect(seen!.credentials).toBe("omit");
      // The custom header (a cross-site simple request cannot set it) IS sent...
      expect(seen!.headers["X-SecureChat"]).toBe("1");
      // ...but NO session header (there is no session yet — this is how we get one).
      expect(seen!.headers["X-SecureChat-Session"]).toBeUndefined();
    });

    it("returns {initialized:false} for a user with no identity yet (first-login)", async () => {
      const fn = vi.fn(async () =>
        ({ ok: true, status: 200, json: async () => ({ userId: "alice", initialized: false }), text: async () => "{}" }) as unknown as Response,
      );
      const res = await ApiClient.bootstrapWrapped(BASE, { fetchImpl: fn as unknown as typeof fetch });
      expect(res.initialized).toBe(false);
      expect(res.userId).toBe("alice");
    });

    it("maps 401/403/429 to AuthError (rejected origin / non-tailnet IP / rate limit)", async () => {
      for (const status of [401, 403, 429]) {
        const fn = vi.fn(async () =>
          ({ ok: false, status, json: async () => ({ detail: "no" }), text: async () => "{}" }) as unknown as Response,
        );
        await expect(
          ApiClient.bootstrapWrapped(BASE, { fetchImpl: fn as unknown as typeof fetch }),
        ).rejects.toBeInstanceOf(AuthError);
      }
    });

    it("maps other non-2xx to HttpError", async () => {
      const fn = vi.fn(async () =>
        ({ ok: false, status: 500, json: async () => ({ detail: "boom" }), text: async () => "{}" }) as unknown as Response,
      );
      await expect(
        ApiClient.bootstrapWrapped(BASE, { fetchImpl: fn as unknown as typeof fetch }),
      ).rejects.toBeInstanceOf(HttpError);
    });
  });
});
