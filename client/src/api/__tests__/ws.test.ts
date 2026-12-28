// src/api/__tests__/ws.test.ts
import { describe, it, expect, vi, afterEach } from "vitest";
import { WsClient } from "../ws";

/** A controllable fake WebSocket that records the URL and exposes event hooks. */
class FakeWebSocket {
  static OPEN = 1;
  static CLOSED = 3;
  static instances: FakeWebSocket[] = [];

  url: string;
  readyState = 0;
  onopen: ((ev: unknown) => void) | null = null;
  onmessage: ((ev: { data: string }) => void) | null = null;
  onclose: ((ev: unknown) => void) | null = null;
  onerror: ((ev: unknown) => void) | null = null;
  closed = false;

  constructor(url: string) {
    this.url = url;
    FakeWebSocket.instances.push(this);
  }

  open() {
    this.readyState = FakeWebSocket.OPEN;
    this.onopen?.({});
  }
  push(obj: unknown) {
    this.onmessage?.({ data: JSON.stringify(obj) });
  }
  fail() {
    this.onerror?.({});
    this.onclose?.({});
  }
  close() {
    this.closed = true;
    this.readyState = FakeWebSocket.CLOSED;
    this.onclose?.({});
  }
}

function fakeApi(tickets: string[]) {
  let i = 0;
  return {
    wsTicket: vi.fn(async () => ({ ticket: tickets[i++] ?? "tkt", expiresInSeconds: 30 })),
  };
}

describe("WsClient", () => {
  afterEach(() => {
    FakeWebSocket.instances = [];
    vi.restoreAllMocks();
  });

  it("mints a ticket then connects with ?ticket= on the ws origin", async () => {
    const api = fakeApi(["tkt-abc"]);
    const ws = new WsClient("wss://chat.example.ts.net", api as never, {
      wsImpl: FakeWebSocket as never,
    });
    await ws.connect();
    expect(api.wsTicket).toHaveBeenCalledTimes(1);
    const sock = FakeWebSocket.instances[0]!;
    expect(sock.url).toContain("/ws?ticket=tkt-abc");
    ws.close();
  });

  it("routes a pushed message frame to the message handler", async () => {
    const api = fakeApi(["tkt-1"]);
    const onMessage = vi.fn();
    const ws = new WsClient("wss://chat.example.ts.net", api as never, {
      wsImpl: FakeWebSocket as never,
      onMessage,
    });
    await ws.connect();
    const sock = FakeWebSocket.instances[0]!;
    sock.open();
    const frame = {
      type: "message",
      convId: "alice|bob",
      envelope: { v: 1, convId: "alice|bob", msgId: "m1", senderId: "bob", senderKeyId: "k", seq: 1, sealed: {}, signature: "s" },
    };
    sock.push(frame);
    expect(onMessage).toHaveBeenCalledTimes(1);
    expect(onMessage).toHaveBeenCalledWith("alice|bob", frame.envelope);
    ws.close();
  });

  it("IGNORES a server keepalive ping frame (no handler fires, socket stays open)", async () => {
    // The server enqueues a `{type:"ping"}` keepalive beat to stop idle-socket churn.
    // The client must tolerate it: it is neither a message nor a presence frame, so
    // no callback fires and nothing throws (forward-compatible unknown-frame handling).
    const api = fakeApi(["tkt-1"]);
    const onMessage = vi.fn();
    const onPresence = vi.fn();
    const ws = new WsClient("wss://chat.example.ts.net", api as never, {
      wsImpl: FakeWebSocket as never,
      onMessage,
      onPresence,
    });
    await ws.connect();
    const sock = FakeWebSocket.instances[0]!;
    sock.open();
    expect(() => sock.push({ type: "ping" })).not.toThrow();
    expect(onMessage).not.toHaveBeenCalled();
    expect(onPresence).not.toHaveBeenCalled();
    expect(sock.closed).toBe(false); // the ping did not tear the socket down
    ws.close();
  });

  it("routes a presence frame to the presence handler", async () => {
    const api = fakeApi(["tkt-1"]);
    const onPresence = vi.fn();
    const ws = new WsClient("wss://chat.example.ts.net", api as never, {
      wsImpl: FakeWebSocket as never,
      onPresence,
    });
    await ws.connect();
    const sock = FakeWebSocket.instances[0]!;
    sock.open();
    sock.push({ type: "presence", userId: "bob", online: true });
    expect(onPresence).toHaveBeenCalledWith({ userId: "bob", online: true });
    ws.close();
  });

  it("routes an inbound typing frame to the typing handler", async () => {
    const api = fakeApi(["tkt-1"]);
    const onTyping = vi.fn();
    const ws = new WsClient("wss://chat.example.ts.net", api as never, {
      wsImpl: FakeWebSocket as never,
      onTyping,
    });
    await ws.connect();
    const sock = FakeWebSocket.instances[0]!;
    sock.open();
    sock.push({ type: "typing", convId: "alice|bob", userId: "bob" });
    expect(onTyping).toHaveBeenCalledTimes(1);
    expect(onTyping).toHaveBeenCalledWith({ convId: "alice|bob", userId: "bob" });
    ws.close();
  });

  it("ignores a typing frame missing convId/userId (forward-compatible)", async () => {
    const api = fakeApi(["tkt-1"]);
    const onTyping = vi.fn();
    const ws = new WsClient("wss://chat.example.ts.net", api as never, {
      wsImpl: FakeWebSocket as never,
      onTyping,
    });
    await ws.connect();
    const sock = FakeWebSocket.instances[0]!;
    sock.open();
    expect(() => sock.push({ type: "typing" })).not.toThrow();
    expect(() => sock.push({ type: "typing", convId: "alice|bob" })).not.toThrow();
    expect(onTyping).not.toHaveBeenCalled();
    expect(sock.closed).toBe(false);
    ws.close();
  });

  it("sendTyping is DEBOUNCED — at most one frame per window while typing", async () => {
    vi.useFakeTimers();
    const api = fakeApi(["tkt-1"]);
    const ws = new WsClient("wss://chat.example.ts.net", api as never, {
      wsImpl: FakeWebSocket as never,
      typingDebounceMs: 3000,
    });
    await ws.connect();
    const sock = FakeWebSocket.instances[0]!;
    sock.open();
    // Capture what the client sends over the socket.
    const sent: unknown[] = [];
    (sock as unknown as { send: (s: string) => void }).send = (s: string) => sent.push(JSON.parse(s));

    ws.sendTyping("alice|bob"); // first -> sends immediately
    ws.sendTyping("alice|bob"); // within window -> suppressed
    ws.sendTyping("alice|bob"); // within window -> suppressed
    expect(sent).toEqual([{ type: "typing", convId: "alice|bob" }]);

    // After the debounce window elapses, the next keystroke sends again.
    await vi.advanceTimersByTimeAsync(3001);
    ws.sendTyping("alice|bob");
    expect(sent).toEqual([
      { type: "typing", convId: "alice|bob" },
      { type: "typing", convId: "alice|bob" },
    ]);
    ws.close();
    vi.useRealTimers();
  });

  it("sendTyping is a no-op when the socket is not open (never throws)", async () => {
    const api = fakeApi(["tkt-1"]);
    const ws = new WsClient("wss://chat.example.ts.net", api as never, {
      wsImpl: FakeWebSocket as never,
    });
    // Not connected yet — sendTyping must not throw.
    expect(() => ws.sendTyping("alice|bob")).not.toThrow();
    ws.close();
  });

  it("re-mints a fresh ticket and reconnects after an unexpected close", async () => {
    vi.useFakeTimers();
    const api = fakeApi(["tkt-1", "tkt-2"]);
    const ws = new WsClient("wss://chat.example.ts.net", api as never, {
      wsImpl: FakeWebSocket as never,
      reconnectDelayMs: 10,
    });
    await ws.connect();
    const first = FakeWebSocket.instances[0]!;
    first.open();
    // simulate the server dropping the socket
    first.fail();
    // advance past the reconnect backoff and let the async ticket mint resolve
    await vi.advanceTimersByTimeAsync(20);
    expect(api.wsTicket).toHaveBeenCalledTimes(2);
    const second = FakeWebSocket.instances[1]!;
    expect(second.url).toContain("ticket=tkt-2");
    ws.close();
    vi.useRealTimers();
  });

  it("reschedules another reconnect when a reconnect ticket mint fails", async () => {
    vi.useFakeTimers();
    // The first reconnect ticket mint rejects (server blip / brief auth hiccup);
    // the client must NOT give up — it should reschedule and eventually open.
    let i = 0;
    const api = {
      wsTicket: vi.fn(async () => {
        i += 1;
        if (i === 1) return { ticket: "tkt-1", expiresInSeconds: 30 }; // initial connect
        if (i === 2) throw new Error("mint failed"); // first reconnect mint fails
        return { ticket: `tkt-${i}`, expiresInSeconds: 30 }; // later reconnect succeeds
      }),
    };
    const ws = new WsClient("wss://chat.example.ts.net", api as never, {
      wsImpl: FakeWebSocket as never,
      reconnectDelayMs: 10,
    });
    await ws.connect();
    const first = FakeWebSocket.instances[0]!;
    first.open();
    first.fail(); // server drops the socket

    // first reconnect attempt: ticket mint rejects
    await vi.advanceTimersByTimeAsync(15);
    expect(api.wsTicket).toHaveBeenCalledTimes(2);
    expect(FakeWebSocket.instances.length).toBe(1); // no new socket yet

    // the failed mint must have rescheduled another attempt -> it succeeds
    await vi.advanceTimersByTimeAsync(50);
    expect(api.wsTicket.mock.calls.length).toBeGreaterThanOrEqual(3);
    const reconnected = FakeWebSocket.instances[1]!;
    expect(reconnected.url).toContain("ticket=tkt-3");
    ws.close();
    vi.useRealTimers();
  });

  it("self-heals when the INITIAL connect ticket mint fails (no manual reload needed)", async () => {
    vi.useFakeTimers();
    // The very first ticket mint rejects (a transient blip in the post-unlock
    // window, exactly when a mint is most likely to race auth). connect() must NOT
    // leave live-push dead: it arms the same self-healing reconnect loop a later
    // unexpected close would, and a subsequent attempt opens the socket.
    let i = 0;
    const api = {
      wsTicket: vi.fn(async () => {
        i += 1;
        if (i === 1) throw new Error("initial mint failed"); // FIRST connect mint fails
        return { ticket: `tkt-${i}`, expiresInSeconds: 30 }; // a later attempt succeeds
      }),
    };
    const ws = new WsClient("wss://chat.example.ts.net", api as never, {
      wsImpl: FakeWebSocket as never,
      reconnectDelayMs: 10,
    });
    // connect() must resolve (not reject) and schedule a reconnect.
    await ws.connect();
    expect(api.wsTicket).toHaveBeenCalledTimes(1);
    expect(FakeWebSocket.instances.length).toBe(0); // no socket opened yet

    // the failed initial mint must have armed a reconnect that then succeeds
    await vi.advanceTimersByTimeAsync(50);
    expect(api.wsTicket.mock.calls.length).toBeGreaterThanOrEqual(2);
    const reconnected = FakeWebSocket.instances[0]!;
    expect(reconnected.url).toContain("ticket=tkt-2");
    ws.close();
    vi.useRealTimers();
  });

  it("stops rescheduling reconnects after close() even mid-failure", async () => {
    vi.useFakeTimers();
    const api = {
      wsTicket: vi.fn(async () => {
        throw new Error("always fails");
      }),
    };
    const ws = new WsClient("wss://chat.example.ts.net", api as never, {
      wsImpl: FakeWebSocket as never,
      reconnectDelayMs: 10,
    });
    // connect() itself fails to mint — should not throw unhandled
    await ws.connect().catch(() => {});
    ws.close();
    const before = api.wsTicket.mock.calls.length;
    await vi.advanceTimersByTimeAsync(100);
    // no further mint attempts after close()
    expect(api.wsTicket.mock.calls.length).toBe(before);
    vi.useRealTimers();
  });

  it("does not reconnect after an intentional close()", async () => {
    vi.useFakeTimers();
    const api = fakeApi(["tkt-1", "tkt-2"]);
    const ws = new WsClient("wss://chat.example.ts.net", api as never, {
      wsImpl: FakeWebSocket as never,
      reconnectDelayMs: 10,
    });
    await ws.connect();
    const first = FakeWebSocket.instances[0]!;
    first.open();
    ws.close();
    await vi.advanceTimersByTimeAsync(50);
    // only the original connect minted a ticket; no reconnect
    expect(api.wsTicket).toHaveBeenCalledTimes(1);
    vi.useRealTimers();
  });
});
