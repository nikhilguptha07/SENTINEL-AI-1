import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it } from "vitest";
import { SentinelContext, type SentinelContextValue } from "@/hooks/useSentinelStore";
import {
  classifyMemoryStatusError,
  createMemoryBankStatusController,
  expectedOrgBankId,
  getMemoryBankStatusPresentation,
  isBankStatusForOrganization,
  type MemoryBankStatusState,
} from "@/pages/memoryBankStatus";
import { MemoryIntelligencePage } from "@/pages/MemoryIntelligencePage";
import { SentinelApiError } from "@/services/apiClient";
import type { OrganizationMemoryStatusFetchResult } from "@/types/api";

const ORG_ID = "550e8400-e29b-41d4-a716-446655440000";
const ORG_B = "660e8400-e29b-41d4-a716-446655440001";

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function makeContext(overrides: Partial<SentinelContextValue> = {}): SentinelContextValue {
  return {
    activePage: "memory",
    setActivePage: () => {},
    user: {
      id: "11111111-1111-4111-8111-111111111111",
      email: "ops@sentinel.io",
      fullName: "Ops User",
      organizationId: ORG_ID,
      organizationName: "Acme Ops",
      authSource: "supabase",
      accessToken: "jwt-token",
    },
    userRole: "member",
    organizations: [],
    switchOrganization: () => {},
    orgContextStatus: "resolved",
    orgContextMessage: null,
    hindsightBankId: `sentinel-org-${ORG_ID}`,
    realtimeStatus: "idle",
    realtimeLastEventAt: null,
    realtimeEventCount: 0,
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
    backendHealth: {
      status: "ok",
      service: "sentinel-ai-backend",
      version: "0.1.0",
      environment: "staging",
      timestamp: "2026-12-21T00:00:00Z",
      checks: {
        memory_module_importable: true,
        groq_configured: true,
        hindsight_configured: true,
        supabase_configured: true,
      },
    },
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

describe("Hindsight organization-scoped memory bank status", () => {
  it("maps every status state honestly with strict missing/unknown key precedence", () => {
    expect(
      getMemoryBankStatusPresentation({
        hasOrganization: true,
        loading: true,
        status: null,
        fetchError: null,
        healthHindsightConfigured: true,
      }).label,
    ).toBe("Checking tenant bank status...");

    // Missing API key from status always shows Not configured.
    expect(
      getMemoryBankStatusPresentation({
        hasOrganization: true,
        loading: false,
        status: {
          bank_id: expectedOrgBankId(ORG_ID),
          provider_key_configured: false,
          bank_exists: null,
          checked_at: "2026-12-21T12:00:00Z",
        },
        fetchError: null,
        healthHindsightConfigured: true,
      }).label,
    ).toBe("Not configured");

    // No organization must NOT override known missing-key health status.
    expect(
      getMemoryBankStatusPresentation({
        hasOrganization: false,
        loading: false,
        status: null,
        fetchError: null,
        healthHindsightConfigured: false,
      }).label,
    ).toBe("Not configured");

    // Unknown health must never claim API key is configured.
    expect(
      getMemoryBankStatusPresentation({
        hasOrganization: false,
        loading: false,
        status: null,
        fetchError: null,
        healthHindsightConfigured: null,
      }).label,
    ).toBe("Bank status not verified");
    expect(
      getMemoryBankStatusPresentation({
        hasOrganization: true,
        loading: false,
        status: null,
        fetchError: "error",
        healthHindsightConfigured: null,
      }).label,
    ).toBe("Bank status not verified");
    expect(
      getMemoryBankStatusPresentation({
        hasOrganization: true,
        loading: false,
        status: null,
        fetchError: null,
        healthHindsightConfigured: null,
      }).label,
    ).toBe("Bank status not verified");

    // 403 and 401 are clearly distinguished from network/provider errors.
    expect(
      getMemoryBankStatusPresentation({
        hasOrganization: true,
        loading: false,
        status: null,
        fetchError: "forbidden",
        healthHindsightConfigured: true,
      }).label,
    ).toBe("Access denied");
    expect(
      getMemoryBankStatusPresentation({
        hasOrganization: true,
        loading: false,
        status: null,
        fetchError: "unauthorized",
        healthHindsightConfigured: true,
      }).label,
    ).toBe("Session expired");

    // Known configured key + unknown/error bank status stays honest.
    expect(
      getMemoryBankStatusPresentation({
        hasOrganization: true,
        loading: false,
        status: {
          bank_id: expectedOrgBankId(ORG_ID),
          provider_key_configured: true,
          bank_exists: null,
          checked_at: "2026-12-21T12:00:00Z",
        },
        fetchError: null,
        healthHindsightConfigured: true,
      }).label,
    ).toBe("API key configured, bank status not verified");
    expect(
      getMemoryBankStatusPresentation({
        hasOrganization: true,
        loading: false,
        status: null,
        fetchError: "error",
        healthHindsightConfigured: true,
      }).label,
    ).toBe("API key configured, bank status not verified");

    expect(
      getMemoryBankStatusPresentation({
        hasOrganization: true,
        loading: false,
        status: {
          bank_id: expectedOrgBankId(ORG_ID),
          provider_key_configured: true,
          bank_exists: true,
          checked_at: "2026-12-21T12:00:00Z",
        },
        fetchError: null,
        healthHindsightConfigured: true,
      }).label,
    ).toBe("Tenant bank provisioned");

    expect(
      getMemoryBankStatusPresentation({
        hasOrganization: true,
        loading: false,
        status: {
          bank_id: expectedOrgBankId(ORG_ID),
          provider_key_configured: true,
          bank_exists: false,
          checked_at: "2026-12-21T12:00:00Z",
        },
        fetchError: null,
        healthHindsightConfigured: true,
      }).label,
    ).toBe("Tenant bank not initialized");
  });

  it("classifies 401, 403 and other errors without leaking sensitive payloads", () => {
    expect(
      classifyMemoryStatusError(new SentinelApiError("secret upstream trace", 401, "UNAUTHORIZED")),
    ).toBe("unauthorized");
    expect(
      classifyMemoryStatusError(new SentinelApiError("private membership details", 403, "FORBIDDEN")),
    ).toBe("forbidden");
    expect(
      classifyMemoryStatusError(new SentinelApiError("bad gateway body", 502, "BAD_GATEWAY")),
    ).toBe("error");
    expect(classifyMemoryStatusError(new Error("network drop"))).toBe("error");
  });

  it("prevents stale org-switch status, rejects mismatched bank IDs, and cancels superseded refreshes", async () => {
    const snapshots: MemoryBankStatusState[] = [];
    const controller = createMemoryBankStatusController((state) => snapshots.push(state));

    const reqOrgA = deferred<OrganizationMemoryStatusFetchResult>();
    const reqOrgB = deferred<OrganizationMemoryStatusFetchResult>();

    const loadA = controller.load(ORG_ID, "resolved", () => reqOrgA.promise);
    const loadB = controller.load(ORG_B, "resolved", () => reqOrgB.promise);

    // Org B resolves first; late Org A response must be ignored completely.
    reqOrgB.resolve({
      kind: "ok",
      data: {
        bank_id: expectedOrgBankId(ORG_B),
        provider_key_configured: true,
        bank_exists: true,
        checked_at: "2026-12-21T12:01:00Z",
      },
    });
    await loadB;

    reqOrgA.resolve({
      kind: "ok",
      data: {
        bank_id: expectedOrgBankId(ORG_ID),
        provider_key_configured: true,
        bank_exists: false,
        checked_at: "2026-12-21T12:00:00Z",
      },
    });
    await loadA;

    expect(controller.getState().activeOrgId).toBe(ORG_B);
    expect(controller.getState().status?.bank_id).toBe(expectedOrgBankId(ORG_B));
    expect(controller.getState().status?.bank_exists).toBe(true);
    expect(isBankStatusForOrganization(controller.getState().status, ORG_ID)).toBe(false);
    expect(isBankStatusForOrganization(controller.getState().status, ORG_B)).toBe(true);

    // Manual refresh cancels an older in-flight refresh for the same organization.
    const refresh1 = deferred<OrganizationMemoryStatusFetchResult>();
    const refresh2 = deferred<OrganizationMemoryStatusFetchResult>();
    const p1 = controller.load(ORG_B, "resolved", () => refresh1.promise);
    const p2 = controller.load(ORG_B, "resolved", () => refresh2.promise);

    refresh2.resolve({
      kind: "ok",
      data: {
        bank_id: expectedOrgBankId(ORG_B),
        provider_key_configured: true,
        bank_exists: false,
        checked_at: "2026-12-21T12:03:00Z",
      },
    });
    await p2;

    refresh1.resolve({
      kind: "ok",
      data: {
        bank_id: expectedOrgBankId(ORG_B),
        provider_key_configured: true,
        bank_exists: true,
        checked_at: "2026-12-21T12:02:00Z",
      },
    });
    await p1;

    expect(controller.getState().status?.bank_exists).toBe(false);
    expect(controller.getState().status?.checked_at).toBe("2026-12-21T12:03:00Z");

    // Backend returning a mismatched bank_id fails closed to error with no status displayed.
    await controller.load(ORG_B, "resolved", async () => ({
      kind: "ok",
      data: {
        bank_id: expectedOrgBankId(ORG_ID),
        provider_key_configured: true,
        bank_exists: true,
        checked_at: "2026-12-21T12:04:00Z",
      },
    }));
    expect(controller.getState().status).toBeNull();
    expect(controller.getState().fetchError).toBe("error");

    // 403 and 401 propagate distinctly.
    await controller.load(ORG_B, "resolved", async () => ({ kind: "forbidden" }));
    expect(controller.getState().fetchError).toBe("forbidden");
    await controller.load(ORG_B, "resolved", async () => ({ kind: "unauthorized" }));
    expect(controller.getState().fetchError).toBe("unauthorized");

    // Cancel prevents an unmounted in-flight request from mutating state.
    const lateReq = deferred<OrganizationMemoryStatusFetchResult>();
    const latePromise = controller.load(ORG_B, "resolved", () => lateReq.promise);
    controller.cancel();
    const stateBeforeResolve = controller.getState();
    lateReq.resolve({
      kind: "ok",
      data: {
        bank_id: expectedOrgBankId(ORG_B),
        provider_key_configured: true,
        bank_exists: true,
        checked_at: "2026-12-21T12:05:00Z",
      },
    });
    await latePromise;
    expect(controller.getState()).toEqual(stateBeforeResolve);
    expect(snapshots.length).toBeGreaterThan(0);
  });

  it("renders honest unverified, unknown-health and not-configured states in MemoryIntelligencePage", () => {
    const unverifiedHtml = renderToStaticMarkup(
      <MemoryRouter initialEntries={["/memory"]}>
        <SentinelContext.Provider value={makeContext()}>
          <MemoryIntelligencePage />
        </SentinelContext.Provider>
      </MemoryRouter>,
    );
    expect(unverifiedHtml).toContain("API key configured, bank status not verified");
    expect(unverifiedHtml).not.toContain("<strong>Configured</strong>");

    const unknownHealthHtml = renderToStaticMarkup(
      <MemoryRouter initialEntries={["/memory"]}>
        <SentinelContext.Provider value={makeContext({ backendHealth: null })}>
          <MemoryIntelligencePage />
        </SentinelContext.Provider>
      </MemoryRouter>,
    );
    expect(unknownHealthHtml).toContain("Bank status not verified");
    expect(unknownHealthHtml).not.toContain("API key configured");

    const missingKeyNoOrgHtml = renderToStaticMarkup(
      <MemoryRouter initialEntries={["/memory"]}>
        <SentinelContext.Provider
          value={makeContext({
            user: {
              id: "11111111-1111-4111-8111-111111111111",
              email: "ops@sentinel.io",
              fullName: "Ops User",
              organizationId: "",
              organizationName: "",
              authSource: "supabase",
              accessToken: "jwt-token",
            },
            orgContextStatus: "missing_membership",
            hindsightBankId: null,
            backendHealth: {
              status: "ok",
              service: "sentinel-ai-backend",
              version: "0.1.0",
              environment: "staging",
              timestamp: "2026-12-21T00:00:00Z",
              checks: {
                memory_module_importable: true,
                groq_configured: true,
                hindsight_configured: false,
                supabase_configured: true,
              },
            },
          })}
        >
          <MemoryIntelligencePage />
        </SentinelContext.Provider>
      </MemoryRouter>,
    );
    expect(missingKeyNoOrgHtml).toContain("Not configured");
    expect(missingKeyNoOrgHtml).not.toContain("API key configured");
  });
});
