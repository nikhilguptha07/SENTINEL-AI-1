import type {
  IncidentRealtimeEvent,
  IncidentRealtimeEventType,
  RealtimeConnectionState,
} from "@/types/api";

export const WS_SUBPROTOCOL = "sentinel.v1";
export const WS_AUTH_PREFIX = "bearer.";
export const DEFAULT_WS_MAX_RECONNECT_ATTEMPTS = 5;
export const DEFAULT_WS_HEARTBEAT_TIMEOUT_MS = 65_000;
export const DEFAULT_REST_FALLBACK_POLL_MS = 30_000;

const VALID_EVENT_TYPES = new Set<IncidentRealtimeEventType>([
  "incident.created",
  "incident.updated",
  "analysis.completed",
]);

/**
 * Convert an HTTP(S) API base URL to a WS(S) URL for `/api/v1/ws/incidents`.
 * Never embeds JWTs or secrets in the URL query string.
 */
export function buildIncidentWsUrl(
  apiBaseUrl: string,
  organizationId?: string,
): string | null {
  const trimmed = (apiBaseUrl ?? "").trim().replace(/\/+$/, "");
  if (!trimmed) return null;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.protocol === "https:") {
    parsed.protocol = "wss:";
  } else if (parsed.protocol === "http:") {
    parsed.protocol = "ws:";
  } else if (parsed.protocol !== "ws:" && parsed.protocol !== "wss:") {
    return null;
  }
  parsed.pathname = `${parsed.pathname.replace(/\/+$/, "")}/api/v1/ws/incidents`;
  parsed.search = "";
  parsed.hash = "";
  if (organizationId && organizationId.trim()) {
    parsed.searchParams.set("organization_id", organizationId.trim());
  }
  return parsed.toString();
}

/**
 * Pass the Supabase JWT via `Sec-WebSocket-Protocol` instead of query string
 * so credentials stay out of proxy access logs and browser history.
 */
export function buildWsProtocols(accessToken: string): string[] {
  const clean = accessToken.trim();
  return [WS_SUBPROTOCOL, `${WS_AUTH_PREFIX}${clean}`];
}

/** Bounded exponential backoff with optional jitter. */
export function computeBackoffDelayMs(
  attempt: number,
  baseMs = 1000,
  maxMs = 30_000,
  randomValue = Math.random(),
): number {
  const clampedAttempt = Math.max(0, Math.min(attempt, 10));
  const raw = Math.min(maxMs, baseMs * 2 ** clampedAttempt);
  const jitterFactor = 0.8 + Math.max(0, Math.min(1, randomValue)) * 0.4;
  return Math.round(Math.min(maxMs, raw * jitterFactor));
}

export function parseIncidentRealtimeEvent(raw: string):
  | { kind: "ping" }
  | { kind: "pong" }
  | { kind: "ready"; organizationId: string; heartbeatIntervalMs: number | null }
  | { kind: "event"; event: IncidentRealtimeEvent }
  | { kind: "ignore" } {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return { kind: "ignore" };
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return { kind: "ignore" };
  }
  const obj = parsed as Record<string, unknown>;
  if (obj.type === "ping") return { kind: "ping" };
  if (obj.type === "pong") return { kind: "pong" };
  if (obj.type === "connection.ready" && typeof obj.organization_id === "string") {
    const rawInterval = obj.heartbeat_interval_seconds;
    const heartbeatIntervalMs =
      typeof rawInterval === "number" && Number.isFinite(rawInterval) && rawInterval > 0
        ? rawInterval * 1000
        : null;
    return {
      kind: "ready",
      organizationId: obj.organization_id,
      heartbeatIntervalMs,
    };
  }
  if (
    typeof obj.type === "string" &&
    VALID_EVENT_TYPES.has(obj.type as IncidentRealtimeEventType) &&
    typeof obj.event_id === "string" &&
    typeof obj.organization_id === "string" &&
    typeof obj.incident_id === "string" &&
    typeof obj.timestamp === "string" &&
    typeof obj.payload === "object" &&
    obj.payload !== null &&
    !Array.isArray(obj.payload)
  ) {
    return {
      kind: "event",
      event: obj as unknown as IncidentRealtimeEvent,
    };
  }
  return { kind: "ignore" };
}

export interface WebSocketLike {
  readonly readyState: number;
  onopen: ((event: unknown) => void) | null;
  onmessage: ((event: { data: unknown }) => void) | null;
  onerror: ((event: unknown) => void) | null;
  onclose: ((event: { code: number; reason?: string }) => void) | null;
  send(data: string): void;
  close(code?: number, reason?: string): void;
}

export interface IncidentWebSocketManagerOptions {
  apiBaseUrl: string;
  organizationId: string;
  accessToken: string;
  onEvent: (event: IncidentRealtimeEvent) => void;
  onStatusChange: (status: RealtimeConnectionState, errorMessage?: string | null) => void;
  onAuthRejected?: (reason: string) => void;
  maxReconnectAttempts?: number;
  baseBackoffMs?: number;
  maxBackoffMs?: number;
  heartbeatTimeoutMs?: number;
  socketFactory?: (url: string, protocols: string[]) => WebSocketLike;
}

const WS_OPEN_STATE = 1;

/**
 * Managed WebSocket lifecycle controller with heartbeat watchdog, exponential backoff
 * reconnect, graceful disconnect, and clean fallback to REST polling.
 */
export class IncidentWebSocketManager {
  private readonly opts: IncidentWebSocketManagerOptions;
  private socket: WebSocketLike | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private watchdogTimer: ReturnType<typeof setTimeout> | null = null;
  private attempts = 0;
  private disposed = false;
  private heartbeatTimeoutMs: number;

  constructor(options: IncidentWebSocketManagerOptions) {
    this.opts = options;
    this.heartbeatTimeoutMs = options.heartbeatTimeoutMs ?? DEFAULT_WS_HEARTBEAT_TIMEOUT_MS;
  }

  connect(): void {
    if (this.disposed) return;
    const url = buildIncidentWsUrl(this.opts.apiBaseUrl, this.opts.organizationId);
    if (!url || !this.opts.accessToken.trim() || !this.opts.organizationId.trim()) {
      this.opts.onStatusChange(
        "fallback_polling",
        "WebSocket URL or session context unavailable; using REST polling fallback.",
      );
      return;
    }

    const factory =
      this.opts.socketFactory ??
      (typeof WebSocket !== "undefined"
        ? (u: string, protocols: string[]) => new WebSocket(u, protocols) as unknown as WebSocketLike
        : null);
    if (!factory) {
      this.opts.onStatusChange("fallback_polling", "WebSocket unavailable in this runtime.");
      return;
    }

    this.clearTimers();
    this.opts.onStatusChange(this.attempts > 0 ? "reconnecting" : "connecting", null);

    let ws: WebSocketLike;
    try {
      ws = factory(url, buildWsProtocols(this.opts.accessToken));
    } catch {
      this.scheduleReconnect("Failed to initialize WebSocket connection.");
      return;
    }
    this.socket = ws;

    ws.onopen = () => {
      if (this.disposed || this.socket !== ws) return;
      this.attempts = 0;
      this.opts.onStatusChange("connected", null);
      this.resetWatchdog();
    };

    ws.onmessage = (msg) => {
      if (this.disposed || this.socket !== ws) return;
      this.resetWatchdog();
      if (typeof msg.data !== "string") return;
      const frame = parseIncidentRealtimeEvent(msg.data);
      if (frame.kind === "ping") {
        if (ws.readyState === WS_OPEN_STATE) {
          try {
            ws.send(JSON.stringify({ type: "pong", timestamp: new Date().toISOString() }));
          } catch {
            // close handler will manage reconnection
          }
        }
        return;
      }
      if (frame.kind === "ready") {
        if (frame.heartbeatIntervalMs) {
          this.heartbeatTimeoutMs = Math.max(
            this.opts.heartbeatTimeoutMs ?? DEFAULT_WS_HEARTBEAT_TIMEOUT_MS,
            frame.heartbeatIntervalMs * 2.5,
          );
          this.resetWatchdog();
        }
        return;
      }
      if (frame.kind === "event") {
        // Defense-in-depth client tenant check: ignore any event not matching active org.
        if (frame.event.organization_id !== this.opts.organizationId) {
          return;
        }
        this.opts.onEvent(frame.event);
      }
    };

    ws.onerror = () => {
      // Wait for onclose to decide retry vs policy rejection.
    };

    ws.onclose = (event) => {
      if (this.socket === ws) {
        this.socket = null;
      }
      this.clearWatchdog();
      if (this.disposed) {
        this.opts.onStatusChange("disconnected", null);
        return;
      }
      // RFC 6455 code 1008 = Policy Violation (auth/tenant/origin denied) — never retry loop.
      if (event.code === 1008) {
        const reason = event.reason || "WebSocket authorization denied.";
        this.opts.onStatusChange("fallback_polling", reason);
        this.opts.onAuthRejected?.(reason);
        return;
      }
      this.scheduleReconnect(event.reason || "Live WebSocket connection interrupted.");
    };
  }

  disconnect(): void {
    this.disposed = true;
    this.clearTimers();
    const active = this.socket;
    this.socket = null;
    if (active) {
      active.onopen = null;
      active.onmessage = null;
      active.onerror = null;
      active.onclose = null;
      try {
        active.close(1000, "Client disconnecting");
      } catch {
        // ignore close errors on already-closed sockets
      }
    }
    this.opts.onStatusChange("disconnected", null);
  }

  private scheduleReconnect(reason: string): void {
    if (this.disposed) return;
    const maxAttempts = this.opts.maxReconnectAttempts ?? DEFAULT_WS_MAX_RECONNECT_ATTEMPTS;
    if (this.attempts >= maxAttempts) {
      this.opts.onStatusChange(
        "fallback_polling",
        `${reason} Switched to REST polling fallback.`,
      );
      return;
    }
    const delayMs = computeBackoffDelayMs(
      this.attempts,
      this.opts.baseBackoffMs ?? 1000,
      this.opts.maxBackoffMs ?? 30_000,
    );
    this.attempts += 1;
    this.opts.onStatusChange("reconnecting", reason);
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      this.connect();
    }, delayMs);
  }

  private resetWatchdog(): void {
    this.clearWatchdog();
    this.watchdogTimer = setTimeout(() => {
      const active = this.socket;
      if (active && !this.disposed) {
        try {
          active.close(4000, "Heartbeat timeout");
        } catch {
          // ignore close error
        }
      }
    }, this.heartbeatTimeoutMs);
  }

  private clearWatchdog(): void {
    if (this.watchdogTimer !== null) {
      clearTimeout(this.watchdogTimer);
      this.watchdogTimer = null;
    }
  }

  private clearTimers(): void {
    this.clearWatchdog();
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
  }
}
