import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";
import { EvidenceCard } from "../src/components/shared/EvidenceCard";
import { MemoryGraph } from "../src/components/shared/MemoryGraph";
import { SentinelContext, type SentinelContextValue } from "../src/hooks/useSentinelStore";
import { resolveApiBaseUrl } from "../src/lib/supabase";
import { formatConfidence } from "../src/lib/utils";
import { FeedbackPage } from "../src/pages/FeedbackPage";
import { IncidentAnalysisPage } from "../src/pages/IncidentAnalysisPage";
import { MemoryIntelligencePage } from "../src/pages/MemoryIntelligencePage";
import { OverviewPage } from "../src/pages/OverviewPage";
import { HttpSentinelApiClient, SentinelApiError } from "../src/services/apiClient";
import { INCIDENT_B_ID, MockSentinelApiClient } from "../src/services/mockApiAdapter";
import { SentinelService } from "../src/services/sentinelService";

function makeContext(overrides: Partial<SentinelContextValue> = {}): SentinelContextValue {
  return {
    activePage: "overview",
    setActivePage: () => {},
    user: {
      id: "11111111-1111-4111-8111-111111111111",
      email: "ops@sentinel.io",
      fullName: "Ops Engineer",
      organizationId: "550e8400-e29b-41d4-a716-446655440000",
      organizationName: "Ops Org",
      authSource: "supabase",
      accessToken: "jwt-token",
    },
    userRole: "owner",
    organizations: [],
    switchOrganization: () => {},
    orgContextStatus: "resolved",
    orgContextMessage: null,
    hindsightBankId: "sentinel-org-550e8400-e29b-41d4-a716-446655440000",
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

describe("Production Rebuild Regression Suite", () => {
  it("never defaults VITE_API_BASE_URL to localhost in production builds", () => {
    expect(resolveApiBaseUrl({ PROD: true, VITE_API_BASE_URL: "" })).toBe("");
    expect(
      resolveApiBaseUrl({ PROD: true, VITE_API_BASE_URL: "https://api.sentinel.example/" }),
    ).toBe("https://api.sentinel.example");
    expect(resolveApiBaseUrl({ PROD: false, VITE_API_BASE_URL: "" })).toBe(
      "http://localhost:8000",
    );
  });

  it("never falls back to MockSentinelApiClient on failed mutations or single-resource 404s", async () => {
    const createSpy = vi
      .spyOn(HttpSentinelApiClient.prototype, "createIncident")
      .mockRejectedValueOnce(new SentinelApiError("Backend down", 503, "DATABASE_ERROR"));
    const analyzeSpy = vi
      .spyOn(HttpSentinelApiClient.prototype, "analyzeIncident")
      .mockRejectedValueOnce(new SentinelApiError("Network unreachable", 0, "NETWORK_ERROR"));
    const feedbackSpy = vi
      .spyOn(HttpSentinelApiClient.prototype, "submitFeedback")
      .mockRejectedValueOnce(new SentinelApiError("Gateway timeout", 504, "TIMEOUT"));
    const detailSpy = vi
      .spyOn(HttpSentinelApiClient.prototype, "getIncidentDetail")
      .mockRejectedValueOnce(new SentinelApiError("Incident missing", 404, "NOT_FOUND"));

    const service = new SentinelService("http://localhost:8000", () => "tok", "auto", true);

    await expect(
      service.createIncident({
        organization_id: "550e8400-e29b-41d4-a716-446655440000",
        title: "Checkout 503 outage",
        service_name: "payment-service",
        environment: "production",
        description: "Checkout failing with 503 errors.",
        error_logs: "ERROR HikariPool timeout",
      }),
    ).rejects.toThrow("Backend down");

    await expect(
      service.analyzeIncident(INCIDENT_B_ID, {
        memory_enabled: true,
        include_reflect: true,
      }),
    ).rejects.toThrow("Network unreachable");

    await expect(
      service.submitFeedback(INCIDENT_B_ID, {
        outcome: "resolved",
        failed_fixes: [],
        recommendation_helpful: true,
        retain_in_memory: true,
      }),
    ).rejects.toThrow("Gateway timeout");

    await expect(service.getIncidentDetail(INCIDENT_B_ID)).rejects.toThrow("Incident missing");

    createSpy.mockRestore();
    analyzeSpy.mockRestore();
    feedbackSpy.mockRestore();
    detailSpy.mockRestore();
  });

  it("MockSentinelApiClient uses version metadata, enforces epistemic verification, and returns live statuses", async () => {
    const client = new MockSentinelApiClient();
    const detail = await client.getIncidentDetail(INCIDENT_B_ID);
    expect(detail.metadata.version).toBe("v2.14.3");
    expect(detail.metadata.release).toBeUndefined();

    // Unverified observation (unresolved) must NOT be marked verified: true
    const created = await client.createIncident({
      organization_id: "550e8400-e29b-41d4-a716-446655440000",
      title: "Unverified spike on search API",
      service_name: "search-service",
      environment: "production",
      description: "Latency increased temporarily without confirmed root cause.",
      error_logs: "WARN slow query duration=4200ms",
    });
    await client.submitFeedback(created.incident_id, {
      outcome: "unresolved",
      engineer_notes: "Still investigating",
      failed_fixes: ["Cleared cache once"],
      recommendation_helpful: false,
      retain_in_memory: true,
    });
    const mem = await client.getIncidentMemories(created.incident_id, true);
    expect(mem.items[0].verified).toBe(false);
    expect(mem.live_recall_status).toBe("success");
    expect(mem.live_reflect_status).toBe("success");
    const afterDetail = await client.getIncidentDetail(created.incident_id);
    expect(afterDetail.status).toBe("open");
  });

  it("renders failed analysis warnings, nullable metadata, and evidence citations honestly", () => {
    const incId = "8a1c6f42-3b7e-4b64-9a41-61f49a7f1101";
    const ctx = makeContext({
      selectedIncidentId: incId,
      incidents: [
        {
          incident_id: incId,
          title: "Checkout 503 outage",
          service_name: "payment-service",
          environment: "production",
          severity: "high",
          status: "open",
          created_at: "2026-12-16T05:22:00Z",
          updated_at: "2026-12-16T05:22:00Z",
        },
      ],
      incidentDetails: {
        [incId]: {
          incident_id: incId,
          organization_id: "550e8400-e29b-41d4-a716-446655440000",
          created_by: null,
          title: "Checkout 503 outage",
          service_name: "payment-service",
          environment: "production",
          description: "Checkout failing with 503 errors.",
          error_logs: "ERROR HikariPool timeout",
          reported_severity: null,
          classified_severity: null,
          status: "open",
          metadata: { version: "v2.14.3", nested: { retries: 3 } },
          created_at: "2026-12-16T05:22:00Z",
          updated_at: "2026-12-16T05:22:00Z",
          latest_analysis: {
            analysis_id: "2c9d1140-6789-4c11-8e23-99a0b1c2d3e4",
            incident_id: incId,
            severity: "high",
            summary: "Automated Groq AI analysis could not complete.",
            root_cause_hypotheses: [],
            recommended_actions: [],
            recalled_memories: [],
            evidence_references: [
              {
                type: "log_signature",
                reference_id: "log_line_1_timeout",
                excerpt: "ERROR HikariPool timeout",
                timestamp: "2026-12-16T05:22:05Z",
              },
            ],
            memory_enabled: true,
            analysis_status: "failed",
            warnings: ["Groq API key is not configured."],
            model_used: null,
          },
          feedback_history: [
            {
              feedback_id: "99887766-5544-4333-8222-11110000aaaa",
              outcome: "resolved",
              confirmed_root_cause: "DB leak",
              successful_fix: "Closed session",
              failed_fixes: [],
              recommendation_helpful: true,
              retained_in_memory: true,
              created_at: "2026-12-16T06:00:00Z",
            },
          ],
        },
      },
      memoriesByIncident: {
        [incId]: [
          {
            memory_reference_id: "44445555-6666-4777-8888-999900001111",
            operation: "recall",
            hindsight_document_id: null,
            verified: false,
            summary: "Recalled 0 historical memory record(s).",
            created_at: "2026-12-16T05:22:05Z",
          },
        ],
      },
    });

    const analysisHtml = renderToStaticMarkup(
      <MemoryRouter>
        <SentinelContext.Provider value={ctx}>
          <IncidentAnalysisPage />
        </SentinelContext.Provider>
      </MemoryRouter>,
    );
    expect(analysisHtml).toContain("AI Analysis Unavailable");
    expect(analysisHtml).toContain("Groq API key is not configured.");
    expect(analysisHtml).toContain("log_line_1_timeout");
    expect(analysisHtml).toContain("{&quot;retries&quot;:3}");

    const feedbackHtml = renderToStaticMarkup(
      <MemoryRouter>
        <SentinelContext.Provider value={ctx}>
          <FeedbackPage />
        </SentinelContext.Provider>
      </MemoryRouter>,
    );
    expect(feedbackHtml).toContain("Retained in Hindsight");

    const memoryHtml = renderToStaticMarkup(
      <MemoryRouter>
        <SentinelContext.Provider value={ctx}>
          <MemoryIntelligencePage />
        </SentinelContext.Provider>
      </MemoryRouter>,
    );
    expect(memoryHtml).toContain("Recall Summary:");
    expect(memoryHtml).toContain("Unverified");
    expect(memoryHtml).not.toContain("Successful Fix:");

    const overviewHtml = renderToStaticMarkup(
      <MemoryRouter>
        <SentinelContext.Provider value={ctx}>
          <OverviewPage />
        </SentinelContext.Provider>
      </MemoryRouter>,
    );
    expect(overviewHtml).not.toContain("Recalled 0 historical memory record(s).");

    const evidenceHtml = renderToStaticMarkup(
      <EvidenceCard
        memory={{
          memory_id: "mem_1",
          incident_ref: null,
          service_name: null,
          summary: "Observation only",
          outcome: null,
          relevance_score: null,
          verified: false,
          recorded_at: null,
        }}
      />,
    );
    expect(evidenceHtml).toContain("Unverified");
    expect(evidenceHtml).not.toContain("NaN");

    const graphHtml = renderToStaticMarkup(
      <MemoryGraph
        memoryEnabled
        incidentId={incId}
        recalledMemories={[
          {
            memory_id: "mem_unverified",
            incident_ref: null,
            service_name: null,
            summary: "Observation",
            outcome: null,
            relevance_score: null,
            verified: false,
            recorded_at: null,
          },
        ]}
        hasReflection={false}
      />,
    );
    expect(graphHtml).toContain("1 Memory Node(s) Connected (0 Verified)");
    expect(formatConfidence(null)).toBe("—");
    expect(formatConfidence(Number.NaN)).toBe("—");
  });
});
