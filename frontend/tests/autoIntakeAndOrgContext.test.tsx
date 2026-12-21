import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { SentinelContext, type SentinelContextValue } from "@/hooks/useSentinelStore";
import { resolveUserOrganizationDetailed } from "@/lib/supabase";
import { AiAnalystPage } from "@/pages/CommandModulesPages";
import { MemoryIntelligencePage } from "@/pages/MemoryIntelligencePage";
import { SettingsPage } from "@/pages/SettingsPage";
import { HttpSentinelApiClient } from "@/services/apiClient";

function createMockContext(overrides: Partial<SentinelContextValue> = {}): SentinelContextValue {
  return {
    activePage: "memory",
    setActivePage: () => {},
    user: {
      id: "user-1",
      email: "sre@example.com",
      fullName: "SRE User",
      organizationId: "",
      organizationName: "No organization membership",
      authSource: "supabase",
      accessToken: "fake-token",
    },
    userRole: null,
    organizations: [],
    switchOrganization: () => {},
    orgContextStatus: "missing_membership",
    orgContextMessage:
      "Your account does not belong to any organization yet. Ask an administrator to add your user to organization_members.",
    hindsightBankId: null,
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
      environment: "production",
      timestamp: "2026-12-19T00:00:00Z",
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

describe("Organization context resolution and automatic message intake", () => {
  it("distinguishes missing_membership, lookup_error, and PGRST200 fallback cleanly", async () => {
    const emptyClient = {
      from: () => ({
        select: () => ({
          eq: () => ({
            order: () => ({
              range: async () => ({ data: [], error: null }),
            }),
          }),
        }),
      }),
    } as unknown as Parameters<typeof resolveUserOrganizationDetailed>[0];

    const missingRes = await resolveUserOrganizationDetailed(emptyClient, "user-empty");
    expect(missingRes.status).toBe("missing_membership");
    expect(missingRes.organization).toBeNull();

    const rlsClient = {
      from: () => ({
        select: () => ({
          eq: () => ({
            order: () => ({
              range: async () => ({ data: null, error: { code: "42501", message: "RLS denied" } }),
            }),
          }),
        }),
      }),
    } as unknown as Parameters<typeof resolveUserOrganizationDetailed>[0];
    const rlsRes = await resolveUserOrganizationDetailed(rlsClient, "user-rls");
    expect(rlsRes.status).toBe("lookup_error");

    const selects: string[] = [];
    const fallbackClient = {
      from: () => ({
        select: (cols: string) => {
          selects.push(cols);
          return {
            eq: () => ({
              order: () => ({
                range: async () =>
                  cols.includes("organizations(")
                    ? { data: null, error: { code: "PGRST200", message: "relationship missing" } }
                    : {
                        data: [
                          {
                            organization_id: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                            role: "owner",
                          },
                        ],
                        error: null,
                      },
              }),
            }),
          };
        },
      }),
    } as unknown as Parameters<typeof resolveUserOrganizationDetailed>[0];

    const fallbackRes = await resolveUserOrganizationDetailed(fallbackClient, "user-fb");
    expect(selects).toEqual([
      "organization_id, role, organizations(id, name, is_demo)",
      "organization_id, role",
    ]);
    expect(fallbackRes.status).toBe("resolved");
    expect(fallbackRes.organization?.organizationId).toBe("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee");
  });

  it("shows explicit missing-membership messaging on MemoryIntelligencePage and SettingsPage", () => {
    const ctx = createMockContext();
    const memHtml = renderToStaticMarkup(
      <SentinelContext.Provider value={ctx}>
        <MemoryIntelligencePage />
      </SentinelContext.Provider>,
    );
    expect(memHtml).toContain("Organization Membership Required");
    expect(memHtml).toContain("Unavailable — no organization membership");
    expect(memHtml).not.toContain("Multi-tenant isolated");

    const settingsHtml = renderToStaticMarkup(
      <SentinelContext.Provider value={ctx}>
        <SettingsPage />
      </SentinelContext.Provider>,
    );
    expect(settingsHtml).toContain("None (no verified organization membership)");
    expect(settingsHtml).toContain("missing_membership");
  });

  it("shows resolved bank ID and automatic message intake composer cleanly", () => {
    const orgId = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    const resolvedCtx = createMockContext({
      orgContextStatus: "resolved",
      orgContextMessage: null,
      userRole: "owner",
      hindsightBankId: `sentinel-org-${orgId}`,
      user: {
        id: "user-1",
        email: "sre@example.com",
        fullName: "SRE User",
        organizationId: orgId,
        organizationName: "Acme Ops",
        authSource: "supabase",
        accessToken: "fake-token",
      },
    });

    const memHtml = renderToStaticMarkup(
      <SentinelContext.Provider value={resolvedCtx}>
        <MemoryIntelligencePage />
      </SentinelContext.Provider>,
    );
    expect(memHtml).toContain(`sentinel-org-${orgId}`);
    expect(memHtml).toContain("Multi-tenant isolated");

    const analystHtml = renderToStaticMarkup(
      <SentinelContext.Provider value={resolvedCtx}>
        <AiAnalystPage />
      </SentinelContext.Provider>,
    );
    expect(analystHtml).toContain("Automatic AI Message Intake");
    expect(analystHtml).toContain("Send &amp; Auto-Process");
    expect(analystHtml).toContain(`sentinel-org-${orgId}`);
  });

  it("validates GET /api/v1/me and POST /api/v1/messages/process contracts in HttpSentinelApiClient", async () => {
    const client = new HttpSentinelApiClient("https://api.example.com", () => "jwt-token");
    const http = (client as unknown as {
      http: {
        get: ReturnType<typeof vi.fn>;
        post: ReturnType<typeof vi.fn>;
      };
    }).http;

    const getSpy = vi.spyOn(http, "get").mockResolvedValue({
      data: {
        user_id: "user-1",
        email: "sre@example.com",
        membership_status: "resolved",
        active_organization_id: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
        active_organization_name: "Acme Ops",
        role: "owner",
        hindsight_bank_id: "sentinel-org-aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
        organizations: [],
        message: null,
      },
    } as never);
    const postSpy = vi.spyOn(http, "post").mockResolvedValue({
      data: {
        message_id: "msg-1",
        intent: "general_conversation",
        confidence: 0.95,
        classification_method: "deterministic_rules",
        matched_signals: ["greeting_or_chatter"],
        organization_id: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
        hindsight_bank_id: "sentinel-org-aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
        processing_steps: [],
        reply: "Hello!",
        incident_created: false,
        incident_id: null,
        incident: null,
        analysis: null,
        replayed: false,
        groq_called: false,
        hindsight_recalled: false,
        memory_retained: false,
        warnings: [],
        provider_status: {
          groq_configured: true,
          hindsight_configured: true,
          supabase_configured: true,
        },
        created_at: "2026-12-19T00:00:00Z",
      },
    } as never);

    const ctx = await client.getAuthContext();
    expect(getSpy).toHaveBeenCalledWith("/api/v1/me");
    expect(ctx.membership_status).toBe("resolved");

    const processed = await client.processMessage(
      { message: "hello" },
      { idempotencyKey: "msg-key-1" },
    );
    expect(postSpy).toHaveBeenCalledWith(
      "/api/v1/messages/process",
      { message: "hello" },
      { headers: { "Idempotency-Key": "msg-key-1" } },
    );
    expect(processed.intent).toBe("general_conversation");
  });
});
