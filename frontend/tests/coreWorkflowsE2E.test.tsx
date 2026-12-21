import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { SentinelContext, type SentinelContextValue } from "@/hooks/useSentinelStore";
import { FeedbackPage } from "@/pages/FeedbackPage";
import { IncidentAnalysisPage } from "@/pages/IncidentAnalysisPage";
import { SubmitIncidentPage } from "@/pages/SubmitIncidentPage";
import { HttpSentinelApiClient } from "@/services/apiClient";
import { SentinelApiError } from "@/services/httpClient";
import { SentinelService } from "@/services/sentinelService";
import type { IncidentAnalysisResponse, IncidentDetailResponse } from "@/types/api";

const INC_ID = "8a1c6f42-3b7e-4b64-9a41-61f49a7f1101";
const ORG_ID = "550e8400-e29b-41d4-a716-446655440000";

function makeDetail(analysis: IncidentAnalysisResponse | null = null): IncidentDetailResponse {
  return {
    incident_id: INC_ID,
    organization_id: ORG_ID,
    created_by: "user-1",
    title: "Checkout HTTP 503 after deploy",
    service_name: "payment-service",
    environment: "production",
    description: "Checkout requests timing out waiting for database connections.",
    error_logs: "ERROR HikariPool-1 connection is not available",
    reported_severity: "high",
    classified_severity: analysis && analysis.analysis_status !== "failed" ? analysis.severity : null,
    status: analysis && analysis.analysis_status !== "failed" ? "investigating" : "open",
    metadata: { region: "ap-south-1", version: "v2.14.3" },
    created_at: "2026-12-19T12:00:00Z",
    updated_at: "2026-12-19T12:05:00Z",
    latest_analysis: analysis,
    feedback_history: [],
  };
}

function makeContext(overrides: Partial<SentinelContextValue> = {}): SentinelContextValue {
  return {
    activePage: "submit",
    setActivePage: () => {},
    user: {
      id: "user-1",
      email: "ops@example.com",
      fullName: "Ops Engineer",
      organizationId: ORG_ID,
      organizationName: "Ops Org",
      authSource: "supabase",
      accessToken: "jwt-token",
    },
    userRole: "owner",
    organizations: [],
    switchOrganization: () => {},
    orgContextStatus: "resolved",
    orgContextMessage: null,
    hindsightBankId: `sentinel-org-${ORG_ID}`,
    realtimeStatus: "connected",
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
    incidents: [
      {
        incident_id: INC_ID,
        title: "Checkout HTTP 503 after deploy",
        service_name: "payment-service",
        environment: "production",
        severity: "high",
        status: "open",
        created_at: "2026-12-19T12:00:00Z",
        updated_at: "2026-12-19T12:05:00Z",
      },
    ],
    incidentDetails: { [INC_ID]: makeDetail() },
    memoriesByIncident: {},
    memoryBankIdByIncident: {},
    liveMemoryByIncident: {},
    metrics: null,
    selectedIncidentId: INC_ID,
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

describe("Core Three Workflows Offline E2E Verification", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("Submit Incident blocks submission without org membership and enables form when resolved", () => {
    const blockedHtml = renderToStaticMarkup(
      <MemoryRouter>
        <SentinelContext.Provider
          value={makeContext({
            orgContextStatus: "missing_membership",
            orgContextMessage: "Add user to organization_members first.",
          })}
        >
          <SubmitIncidentPage />
        </SentinelContext.Provider>
      </MemoryRouter>,
    );
    expect(blockedHtml).toContain("Organization Membership Required");
    expect(blockedHtml).toContain("Add user to organization_members first.");
    expect(blockedHtml).toContain("disabled=\"\"");

    const okHtml = renderToStaticMarkup(
      <MemoryRouter>
        <SentinelContext.Provider value={makeContext()}>
          <SubmitIncidentPage />
        </SentinelContext.Provider>
      </MemoryRouter>,
    );
    expect(okHtml).toContain("Submit &amp; Analyze Incident");
    expect(okHtml).not.toContain("Organization Membership Required");
  });

  it("Incident Analysis renders completed, degraded, failed, and empty-selection states honestly", () => {
    const emptyHtml = renderToStaticMarkup(
      <MemoryRouter>
        <SentinelContext.Provider
          value={makeContext({ incidents: [], incidentDetails: {}, selectedIncidentId: "" })}
        >
          <IncidentAnalysisPage />
        </SentinelContext.Provider>
      </MemoryRouter>,
    );
    expect(emptyHtml).toContain("Select or submit an incident");
    expect(emptyHtml).toContain("disabled=\"\"");

    const completedAnalysis: IncidentAnalysisResponse = {
      analysis_id: "an-1",
      incident_id: INC_ID,
      severity: "critical",
      summary: "Likely pool exhaustion.",
      root_cause_hypotheses: [
        {
          hypothesis: "DB pool leak in checkout retry path.",
          confidence: 0.82,
          is_verified: false,
          rationale: "Matches HikariPool timeout.",
        },
      ],
      recommended_actions: [
        {
          step: 1,
          action: "Inspect active PostgreSQL connections.",
          risk_level: "safe_read_only",
          source: "groq_reasoning",
        },
      ],
      recalled_memories: [],
      evidence_references: [],
      memory_enabled: true,
      analysis_status: "completed",
      warnings: [],
      model_used: "openai/gpt-oss-120b",
      created_at: "2026-12-19T12:05:00Z",
    };
    const completedHtml = renderToStaticMarkup(
      <MemoryRouter>
        <SentinelContext.Provider
          value={makeContext({ incidentDetails: { [INC_ID]: makeDetail(completedAnalysis) } })}
        >
          <IncidentAnalysisPage />
        </SentinelContext.Provider>
      </MemoryRouter>,
    );
    expect(completedHtml).toContain("openai/gpt-oss-120b");
    expect(completedHtml).toContain("Unverified Hypothesis");
    expect(completedHtml).toContain("Safe Read-Only");

    const failedHtml = renderToStaticMarkup(
      <MemoryRouter>
        <SentinelContext.Provider
          value={makeContext({
            incidentDetails: {
              [INC_ID]: makeDetail({
                ...completedAnalysis,
                analysis_status: "failed",
                root_cause_hypotheses: [],
                recommended_actions: [],
                model_used: null,
                warnings: ["Groq upstream timeout."],
              }),
            },
          })}
        >
          <IncidentAnalysisPage />
        </SentinelContext.Provider>
      </MemoryRouter>,
    );
    expect(failedHtml).toContain("AI Analysis Unavailable");
    expect(failedHtml).toContain("Groq upstream timeout.");
    expect(failedHtml).not.toContain("Model: openai/gpt-oss-120b");

    const degradedHtml = renderToStaticMarkup(
      <MemoryRouter>
        <SentinelContext.Provider
          value={makeContext({
            incidentDetails: {
              [INC_ID]: makeDetail({
                ...completedAnalysis,
                analysis_status: "degraded_no_memory",
                warnings: ["Hindsight unavailable."],
              }),
            },
          })}
        >
          <IncidentAnalysisPage />
        </SentinelContext.Provider>
      </MemoryRouter>,
    );
    expect(degradedHtml).toContain("Degraded Mode");
    expect(degradedHtml).toContain("Hindsight unavailable.");
  });

  it("Engineer Feedback shows epistemic notice and persisted retention status honestly", () => {
    const detail = makeDetail();
    detail.feedback_history = [
      {
        feedback_id: "fb-1",
        incident_id: INC_ID,
        outcome: "resolved",
        confirmed_root_cause: "Unclosed DB transaction",
        successful_fix: "Closed session properly",
        failed_fixes: ["Restarted pods"],
        recommendation_helpful: true,
        engineer_notes: "Verified under load",
        retained_in_memory: false,
        created_at: "2026-12-19T12:10:00Z",
      },
    ];
    const html = renderToStaticMarkup(
      <MemoryRouter>
        <SentinelContext.Provider
          value={makeContext({ incidentDetails: { [INC_ID]: detail } })}
        >
          <FeedbackPage />
        </SentinelContext.Provider>
      </MemoryRouter>,
    );
    expect(html).toContain("Unclosed DB transaction");
    expect(html).toContain("Restarted pods");
    expect(html).toContain("Not Retained in Hindsight");
    expect(html).toContain("Epistemic Verification Notice");
  });

  it("SentinelService never falls back to mock on 401/403/409/422/503 mutations across all three workflows", async () => {
    const service = new SentinelService("https://api.example.com", () => "jwt", "auto", true);

    for (const [status, code] of [
      [401, "UNAUTHORIZED"],
      [403, "FORBIDDEN"],
      [409, "IDEMPOTENCY_CONFLICT"],
      [422, "VALIDATION_ERROR"],
      [503, "DATABASE_ERROR"],
    ] as const) {
      vi.spyOn(HttpSentinelApiClient.prototype, "createIncident").mockRejectedValueOnce(
        new SentinelApiError("err", status, code),
      );
      await expect(
        service.createIncident(
          {
            organization_id: ORG_ID,
            title: "Test incident",
            service_name: "svc",
            environment: "staging",
            description: "Valid description text",
            error_logs: "ERROR 503",
          },
          { idempotencyKey: "k-1" },
        ),
      ).rejects.toMatchObject({ status, code });
    }

    vi.spyOn(HttpSentinelApiClient.prototype, "analyzeIncident").mockRejectedValueOnce(
      new SentinelApiError("auth", 401, "UNAUTHORIZED"),
    );
    await expect(
      service.analyzeIncident(INC_ID, { memory_enabled: true, include_reflect: true }),
    ).rejects.toMatchObject({ status: 401 });

    vi.spyOn(HttpSentinelApiClient.prototype, "submitFeedback").mockRejectedValueOnce(
      new SentinelApiError("conflict", 409, "CONFLICT"),
    );
    await expect(
      service.submitFeedback(INC_ID, {
        outcome: "resolved",
        failed_fixes: [],
        recommendation_helpful: true,
        retain_in_memory: true,
      }),
    ).rejects.toMatchObject({ status: 409 });
  });
});
