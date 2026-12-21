import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import { SentinelContext, type SentinelContextValue } from "@/hooks/useSentinelStore";
import { LiveMonitoringPage } from "@/pages/CommandModulesPages";
import {
  buildIncidentWsUrl,
  buildWsProtocols,
  computeBackoffDelayMs,
  IncidentWebSocketManager,
  type WebSocketLike,
  WS_AUTH_PREFIX,
  WS_SUBPROTOCOL,
} from "@/services/wsClient";
import type { IncidentRealtimeEvent, RealtimeConnectionState } from "@/types/api";

class FakeSocket implements WebSocketLike {
  readyState = 1;
  onopen: ((event: unknown) => void) | null = null;
  onmessage: ((event: { data: unknown }) => void) | null = null;
  onerror: ((event: unknown) => void) | null = null;
  onclose: ((event: { code: number; reason?: string }) => void) | null = null;
  sent: string[] = [];
  closeCalls: Array<{ code?: number; reason?: string }> = [];

  constructor(
    public readonly url: string,
    public readonly protocols: string[],
  ) {}

  send(data: string): void {
    this.sent.push(data);
  }

  close(code?: number, reason?: string): void {
    this.readyState = 3;
    this.closeCalls.push({ code, reason });
    this.onclose?.({ code: code ?? 1000, reason });
  }
}

function makeContext(overrides: Partial<SentinelContextValue> = {}): SentinelContextValue {
  return {
    activePage: "monitoring",
    setActivePage: () => {},
    user: {
      id: "user-1",
      email: "sre@example.com",
      fullName: "SRE User",
      organizationId: "org-1",
      organizationName: "Org 1",
      authSource: "supabase",
      accessToken: "fake-token",
    },
    userRole: "owner",
    organizations: [],
    switchOrganization: () => {},
    orgContextStatus: "resolved",
    orgContextMessage: null,
    hindsightBankId: "sentinel-org-org-1",
    realtimeStatus: "connected",
    realtimeLastEventAt: "2026-12-19T13:00:00Z",
    realtimeEventCount: 3,
    realtimeError: null,
    authLoading: false,
    authError: null,
    sessionExpired: false,
    signInWithEmail: async () => false,
    signUpWithEmail: async () => false,
    continueInDemoMode: () => false,
    signOut: async () => {},
    adapterMode: "live",
    setAdapterMode: () => {},
    dataOrigin: "live_backend",
    backendHealth: null,
    statusBanner: null,
    incidents: [],
    incidentDetails: {},
    memoriesByIncident: {},
    memoryBankIdByIncident: {},
    liveMemoryByIncident: {},
    metrics: null,
    selectedIncidentId: "",
    setSelectedIncidentId: () => {},
    lastComparison: null,
    loadingData: false,
    actionLoading: false,
    actionError: null,
    clearActionError: () => {},
    refreshDashboard: async () => {},
    loadIncidentDetail: async () => null,
    refreshIncidentMemories: async () => null,
    createIncident: async () => null,
    runAnalysis: async () => null,
    processUserMessage: async () => null,
    runComparison: async () => null,
    submitFeedback: async () => null,
    listOrganizationMembers: async () => null,
    listInvitations: async () => null,
    createInvitation: async () => null,
    revokeInvitation: async () => null,
    acceptInvitation: async () => null,
    updateMemberRole: async () => null,
    removeMember: async () => null,
    createPersonalWorkspace: async () => null,
    getOrganizationMemoryStatus: async () => ({ kind: "error" }),
    resetMockDemo: async () => {},
    ...overrides,
  };
}

describe("WebSocket Live Monitoring Client", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("builds safe WSS/WS URLs without query-string JWTs and encodes subprotocol auth", () => {
    const url = buildIncidentWsUrl("https://sentinel-ai-1-zwry.onrender.com/", "org-123");
    expect(url).toBe("wss://sentinel-ai-1-zwry.onrender.com/api/v1/ws/incidents?organization_id=org-123");
    expect(url).not.toContain("token=");

    expect(buildIncidentWsUrl("http://localhost:8000", "org-1")).toBe(
      "ws://localhost:8000/api/v1/ws/incidents?organization_id=org-1",
    );
    expect(buildIncidentWsUrl("")).toBeNull();
    expect(buildIncidentWsUrl("not-a-url")).toBeNull();

    expect(buildWsProtocols("abc.def.ghi")).toEqual([
      WS_SUBPROTOCOL,
      `${WS_AUTH_PREFIX}abc.def.ghi`,
    ]);
  });

  it("computes bounded exponential backoff delays deterministically", () => {
    expect(computeBackoffDelayMs(0, 1000, 30000, 0.5)).toBe(1000);
    expect(computeBackoffDelayMs(1, 1000, 30000, 0.5)).toBe(2000);
    expect(computeBackoffDelayMs(2, 1000, 30000, 0.5)).toBe(4000);
    expect(computeBackoffDelayMs(10, 1000, 10000, 1.0)).toBe(10000);
  });

  it("handles heartbeat pong, delivers matching org events, and drops cross-tenant events", () => {
    const sockets: FakeSocket[] = [];
    const events: IncidentRealtimeEvent[] = [];
    const statuses: RealtimeConnectionState[] = [];

    const manager = new IncidentWebSocketManager({
      apiBaseUrl: "https://api.example.com",
      organizationId: "org-a",
      accessToken: "jwt-a",
      onEvent: (ev) => events.push(ev),
      onStatusChange: (st) => statuses.push(st),
      socketFactory: (url, protocols) => {
        const s = new FakeSocket(url, protocols);
        sockets.push(s);
        return s;
      },
    });

    manager.connect();
    expect(sockets).toHaveLength(1);
    expect(sockets[0].protocols).toEqual([WS_SUBPROTOCOL, `${WS_AUTH_PREFIX}jwt-a`]);

    sockets[0].onopen?.({});
    expect(statuses).toContain("connected");

    // Server ping triggers pong reply
    sockets[0].onmessage?.({ data: JSON.stringify({ type: "ping" }) });
    expect(JSON.parse(sockets[0].sent[0]).type).toBe("pong");

    // Cross-tenant event MUST be ignored client-side as defense-in-depth
    sockets[0].onmessage?.({
      data: JSON.stringify({
        type: "incident.created",
        event_id: "evt-other",
        organization_id: "org-b",
        incident_id: "inc-b",
        timestamp: "2026-12-19T13:00:00Z",
        payload: { incident_id: "inc-b", created_at: "2026-12-19T13:00:00Z" },
      }),
    });
    expect(events).toHaveLength(0);

    // Same-org event is delivered
    sockets[0].onmessage?.({
      data: JSON.stringify({
        type: "analysis.completed",
        event_id: "evt-a1",
        organization_id: "org-a",
        incident_id: "inc-a",
        timestamp: "2026-12-19T13:01:00Z",
        payload: {
          incident_id: "inc-a",
          analysis_id: "an-1",
          severity: "high",
          analysis_status: "completed",
          created_at: "2026-12-19T13:01:00Z",
        },
      }),
    });
    expect(events).toHaveLength(1);
    expect(events[0].type).toBe("analysis.completed");

    // Graceful disconnect sends code 1000 and prevents reconnect
    manager.disconnect();
    expect(sockets[0].closeCalls[0]?.code).toBe(1000);
    expect(statuses[statuses.length - 1]).toBe("disconnected");
  });

  it("stops retrying immediately on 1008 policy rejection and invokes onAuthRejected", () => {
    vi.useFakeTimers();
    const sockets: FakeSocket[] = [];
    const statuses: RealtimeConnectionState[] = [];
    const onAuthRejected = vi.fn();

    const manager = new IncidentWebSocketManager({
      apiBaseUrl: "https://api.example.com",
      organizationId: "org-a",
      accessToken: "revoked-jwt",
      onEvent: () => {},
      onStatusChange: (st) => statuses.push(st),
      onAuthRejected,
      socketFactory: (url, protocols) => {
        const s = new FakeSocket(url, protocols);
        sockets.push(s);
        return s;
      },
    });

    manager.connect();
    sockets[0].onclose?.({ code: 1008, reason: "FORBIDDEN" });
    vi.advanceTimersByTime(60_000);

    expect(sockets).toHaveLength(1);
    expect(onAuthRejected).toHaveBeenCalledWith("FORBIDDEN");
    expect(statuses[statuses.length - 1]).toBe("fallback_polling");
    manager.disconnect();
  });

  it("reconnects with backoff and transitions to REST polling fallback after max attempts", () => {
    vi.useFakeTimers();
    const sockets: FakeSocket[] = [];
    const statuses: RealtimeConnectionState[] = [];

    const manager = new IncidentWebSocketManager({
      apiBaseUrl: "https://api.example.com",
      organizationId: "org-a",
      accessToken: "jwt-a",
      maxReconnectAttempts: 2,
      baseBackoffMs: 500,
      maxBackoffMs: 5000,
      onEvent: () => {},
      onStatusChange: (st) => statuses.push(st),
      socketFactory: (url, protocols) => {
        const s = new FakeSocket(url, protocols);
        sockets.push(s);
        return s;
      },
    });

    manager.connect();
    expect(sockets).toHaveLength(1);

    sockets[0].onclose?.({ code: 1006, reason: "Network drop" });
    expect(statuses[statuses.length - 1]).toBe("reconnecting");
    vi.advanceTimersByTime(1000);
    expect(sockets).toHaveLength(2);

    sockets[1].onclose?.({ code: 1006, reason: "Network drop" });
    vi.advanceTimersByTime(2000);
    expect(sockets).toHaveLength(3);

    sockets[2].onclose?.({ code: 1006, reason: "Network drop" });
    expect(statuses[statuses.length - 1]).toBe("fallback_polling");
    vi.advanceTimersByTime(30_000);
    expect(sockets).toHaveLength(3);
    manager.disconnect();
  });

  it("renders truthful LiveMonitoringPage status for connected, fallback polling, and mock modes", () => {
    const connectedHtml = renderToStaticMarkup(
      <SentinelContext.Provider value={makeContext()}>
        <LiveMonitoringPage />
      </SentinelContext.Provider>,
    );
    expect(connectedHtml).toContain("WebSocket Live Connected");
    expect(connectedHtml).toContain("sentinel-org-org-1");
    expect(connectedHtml).toContain("3 event(s) received");

    const fallbackHtml = renderToStaticMarkup(
      <SentinelContext.Provider
        value={makeContext({
          realtimeStatus: "fallback_polling",
          realtimeError: "WebSocket unreachable.",
        })}
      >
        <LiveMonitoringPage />
      </SentinelContext.Provider>,
    );
    expect(fallbackHtml).toContain("REST Polling Fallback Active");
    expect(fallbackHtml).toContain("WebSocket unreachable.");

    const mockHtml = renderToStaticMarkup(
      <SentinelContext.Provider
        value={makeContext({
          dataOrigin: "mock_adapter",
          realtimeStatus: "disconnected",
        })}
      >
        <LiveMonitoringPage />
      </SentinelContext.Provider>,
    );
    expect(mockHtml).toContain("Mock Stream Active");
  });
});
