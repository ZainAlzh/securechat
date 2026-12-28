// src/api/ws.ts
//
// SecureChat live-push WebSocket client. A native browser WebSocket cannot send
// custom headers, so auth is a one-use `?ticket=` minted by the authenticated REST
// route POST /ws/ticket (Finding F5). This client mints a ticket, connects, routes
// the two server frame types (presence + message) to callbacks, and re-mints a
// fresh ticket on every reconnect.
//
// Frames the relay sends (server ws.py):
//   { type: "presence", userId, online: boolean }
//   { type: "message",  convId, envelope: Envelope }
//
// SECURITY: the relay is blind — frames carry only opaque ciphertext envelopes; no
// plaintext or keys ever transit this layer. Nothing here is persisted.
import type { Envelope } from "../crypto/types";

export interface PresenceFrame {
  userId?: string;
  online: boolean;
}

/** An ephemeral "X is typing" frame relayed by the server (carries NO message text). */
export interface TypingFrame {
  /** The conversation the typist is composing in (e.g. "alice|bob"). */
  convId: string;
  /** The userId of the OTHER party who is typing. */
  userId: string;
}

/** Minimal WebSocket shape so a fake can be injected in tests. */
interface WsLike {
  onopen: ((ev: unknown) => void) | null;
  onmessage: ((ev: { data: unknown }) => void) | null;
  onclose: ((ev: unknown) => void) | null;
  onerror: ((ev: unknown) => void) | null;
  /** Send a frame to the server (used ONLY for the ephemeral typing signal). */
  send(data: string): void;
  close(): void;
}

type WsCtor = new (url: string) => WsLike;

/** The REST surface this client needs (only the ticket minter). */
interface TicketSource {
  wsTicket(): Promise<{ ticket: string }>;
}

export interface WsClientOptions {
  onMessage?: (convId: string, envelope: Envelope) => void;
  onPresence?: (presence: PresenceFrame) => void;
  /**
   * Connection-state callback (Task 3.6): `true` once the socket opens, `false` on
   * close/error. Added so the UI can show a calm "connected / reconnecting" state and
   * derive our own online status. Carries NO plaintext (it is a pure boolean) and
   * persists nothing.
   */
  onConnectionChange?: (connected: boolean) => void;
  /**
   * Inbound ephemeral typing signal: the OTHER party is composing in `convId`. NEVER
   * persisted; carries NO message text (only the typist's userId + the convId). The UI
   * shows a transient "X is typing…" and auto-clears it on a short timeout.
   */
  onTyping?: (typing: TypingFrame) => void;
  /** Injectable WebSocket constructor (defaults to the global). */
  wsImpl?: WsCtor;
  /** Backoff before a reconnect attempt (ms). */
  reconnectDelayMs?: number;
  /**
   * Debounce window (ms) for OUTBOUND typing signals: while the user is actively
   * typing we send at most ONE `{"type":"typing"}` frame per window (a "stopped" is
   * implicit — the peer auto-clears when no further frame arrives). Defaults to 3s.
   */
  typingDebounceMs?: number;
}

export class WsClient {
  private readonly wsOrigin: string;
  private readonly api: TicketSource;
  private readonly wsCtor: WsCtor;
  private readonly reconnectDelayMs: number;
  private readonly onMessage?: (convId: string, envelope: Envelope) => void;
  private readonly onPresence?: (presence: PresenceFrame) => void;
  private readonly onConnectionChange?: (connected: boolean) => void;
  private readonly onTyping?: (typing: TypingFrame) => void;
  private readonly typingDebounceMs: number;

  private sock: WsLike | null = null;
  /** Set by close() so an intentional teardown never triggers a reconnect. */
  private closed = false;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  /** Timestamp of the last OUTBOUND typing frame (per-conv), for debouncing. */
  private lastTypingSentAt = new Map<string, number>();

  /** @param wsOrigin e.g. "wss://host.ts.net" (scheme + host, no path). */
  constructor(wsOrigin: string, api: TicketSource, opts: WsClientOptions = {}) {
    this.wsOrigin = wsOrigin.replace(/\/+$/, "");
    this.api = api;
    this.wsCtor = opts.wsImpl ?? (globalThis.WebSocket as unknown as WsCtor);
    this.reconnectDelayMs = opts.reconnectDelayMs ?? 1000;
    this.onMessage = opts.onMessage;
    this.onPresence = opts.onPresence;
    this.onConnectionChange = opts.onConnectionChange;
    this.onTyping = opts.onTyping;
    this.typingDebounceMs = opts.typingDebounceMs ?? 3000;
  }

  /**
   * Send an ephemeral "I am typing" signal for `convId` to the server, which relays
   * it (membership-checked) to the OTHER member only. DEBOUNCED: at most one frame per
   * `typingDebounceMs` window per conversation while the user keeps typing (a "stopped"
   * is implicit — the peer auto-clears its indicator when no further frame arrives).
   *
   * Carries NO message text — only `{type:"typing", convId}`. A no-op (never throws) if
   * the socket is not open or a send fails; the indicator is best-effort, never blocking.
   */
  sendTyping(convId: string): void {
    const sock = this.sock;
    if (sock === null) return; // not connected — nothing to signal over
    const now = Date.now();
    const last = this.lastTypingSentAt.get(convId) ?? 0;
    if (now - last < this.typingDebounceMs) return; // within the window — suppress
    this.lastTypingSentAt.set(convId, now);
    try {
      sock.send(JSON.stringify({ type: "typing", convId }));
    } catch {
      // Best-effort: a failed send (socket mid-teardown) just drops the signal; the
      // debounce timestamp is already set, but the peer's auto-clear covers a miss.
    }
  }

  /** Mint a fresh ticket and open the socket. Safe to call once after construction. */
  async connect(): Promise<void> {
    this.closed = false;
    // If the FIRST ticket-mint/openSocket fails (a transient blip in the
    // post-unlock window, exactly when a mint is most likely to race auth), arm
    // the same self-healing reconnect loop an unexpected close would — don't let
    // the rejection escape and leave live-push silently dead until a manual
    // reload (REST sync still works, but presence/push would stay down). A
    // deliberate close() still stops the loop (scheduleReconnect no-ops once closed).
    await this.openSocket().catch(() => this.scheduleReconnect());
  }

  private async openSocket(): Promise<void> {
    if (this.closed) return;
    const { ticket } = await this.api.wsTicket();
    if (this.closed) return; // closed while minting — abort
    const url = `${this.wsOrigin}/ws?ticket=${encodeURIComponent(ticket)}`;
    const sock = new this.wsCtor(url);
    this.sock = sock;

    sock.onopen = () => this.onConnectionChange?.(true);
    sock.onmessage = (ev) => this.handleFrame(ev.data);
    // A close OR an error both end this socket; reconnect once, with backoff.
    sock.onclose = () => this.handleClose();
    sock.onerror = () => {
      /* surfaced via onclose; nothing to persist */
    };
  }

  private handleFrame(data: unknown): void {
    if (typeof data !== "string") return;
    let frame: unknown;
    try {
      frame = JSON.parse(data);
    } catch {
      return; // ignore malformed frames (the relay never sends them)
    }
    if (!frame || typeof frame !== "object") return;
    const f = frame as Record<string, unknown>;
    if (
      f.type === "message" &&
      typeof f.convId === "string" &&
      // Defence-in-depth: only forward a plausibly-shaped envelope object (the crypto
      // layer fails closed on a bad envelope anyway, but reject obviously-malformed
      // frames — primitives/arrays — before they reach the store).
      typeof f.envelope === "object" &&
      f.envelope !== null &&
      !Array.isArray(f.envelope)
    ) {
      this.onMessage?.(f.convId, f.envelope as Envelope);
    } else if (f.type === "presence" && typeof f.online === "boolean") {
      this.onPresence?.({
        userId: typeof f.userId === "string" ? f.userId : undefined,
        online: f.online,
      });
    } else if (
      f.type === "typing" &&
      typeof f.convId === "string" &&
      typeof f.userId === "string"
    ) {
      // Ephemeral typing relay (the OTHER party is composing). Carries NO message
      // text. A frame missing convId/userId is ignored (forward-compatible).
      this.onTyping?.({ convId: f.convId, userId: f.userId });
    }
    // Unknown frame types are ignored (forward-compatible).
  }

  private handleClose(): void {
    this.sock = null;
    // Drop the per-conv typing debounce timestamps: a fresh socket should be able to
    // signal immediately (the old `send` would have thrown anyway).
    this.lastTypingSentAt.clear();
    this.onConnectionChange?.(false);
    this.scheduleReconnect();
  }

  /**
   * Schedule a reconnect (mint a fresh one-use ticket, open a new socket). If the
   * ticket mint itself fails — exactly the server-blip / brief-auth-hiccup case
   * where auto-reconnect matters most — reschedule another attempt rather than
   * giving up, so the live-push socket self-heals without an explicit connect().
   * Guards: a deliberate close() stops the loop, and only one attempt is in flight
   * at a time (the existing reconnectTimer guard).
   */
  private scheduleReconnect(): void {
    if (this.closed) return; // intentional close — do not reconnect
    if (this.reconnectTimer !== null) return; // a reconnect is already scheduled
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      if (this.closed) return; // closed while waiting out the backoff
      // Re-mint a brand-new ticket (one-use) for the new socket. On a failed mint,
      // reschedule another reconnect (a successful open will keep the socket up;
      // an unexpected close re-enters this same path).
      void this.openSocket().catch(() => {
        this.scheduleReconnect();
      });
    }, this.reconnectDelayMs);
  }

  /** Tear down the socket and cancel any pending reconnect. Idempotent. */
  close(): void {
    this.closed = true;
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    if (this.sock) {
      try {
        this.sock.close();
      } catch {
        /* ignore */
      }
      this.sock = null;
    }
  }
}
