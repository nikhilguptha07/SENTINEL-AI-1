import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";
import vercelConfig from "../vercel.json";
import {
  isNotFoundError,
  isUnauthorizedError,
  pruneAndMergeIncidentCache,
  resolveDashboardOriginAndBanner,
  selectLatestFeedback,
} from "../src/hooks/sentinelCacheUtils";
import { SentinelContext, type SentinelContextValue } from "../src/hooks/useSentinelStore";
import { ReportsAnalyticsPage } from "../src/pages/CommandModulesPages";
import { MemoryComparisonPage } from "../src/pages/MemoryComparisonPage";
import { MemoryIntelligencePage } from "../src/pages/MemoryIntelligencePage";
import { HttpSentinelApiClient, SentinelApiError } from "../src/services/apiClient";
import { MockSentinelApiClient } from "../src/services/mockApiAdapter";
import type { FeedbackRecord, IncidentAnalysisResponse } from "../src/types/api";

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

function makeAnalysis(overrides: Partial<IncidentAnalysisResponse> = {}): IncidentAnalysisResponse {
  return {
    analysis_id: "2c9d1140-6789-4c11-8e23-99a0b1c2d3e4",
    incident_id: "8a1c6f42-3b7e-4b64-9a41-61f49a7f1101",
    severity: "high",
    summary: "Analysis summary text",
    root_cause_hypotheses: [],
    recommended_actions: [
      {
        step: 1,
        action: "Check DB active pool count",
        risk_level: "safe_read_only",
        source: "groq_reasoning",
      },
    ],
    recalled_memories: [],
    evidence_references: [],
    memory_enabled: false,
    analysis_status: "completed",
    warnings: [],
    model_used: "openai/gpt-oss-120b",
    ...overrides,
  };
}

describe("Final Adversarial Review Remediation — Frontend", () => {
  it("H-02: Failed Remediation Registry works with live-enriched memories and feedback fallback without duplicates", () => {
    const incA = "8a1c6f42-3b7e-4b64-9a41-61f49a7f1101";
    const incB = "8a1c6f42-3b7e-4b64-9a41-61f49a7f1102";
    const ctx = makeContext({
      selectedIncidentId: incA,
      incidents: [
        {
          incident_id: incA,
          title: "Checkout 503",
          service_name: "payment-service",
          environment: "production",
          severity: "high",
          status: "resolved",
          created_at: "2026-12-16T05:00:00Z",
          updated_at: "2026-12-16T06:00:00Z",
        },
        {
          incident_id: incB,
          title: "Auth 429 spike",
          service_name: "auth-gateway",
          environment: "production",
          severity: "medium",
          status: "open",
          created_at: "2026-12-16T07:00:00Z",
          updated_at: "2026-12-16T07:05:00Z",
        },
      ],
      metrics: {
        organization_id: "550e8400-e29b-41d4-a716-446655440000",
        total_incidents: 20,
        resolved_incidents: 10,
        verified_memories_retained: 14,
        severity_breakdown: { critical: 2, high: 6, medium: 8, low: 4 },
        helpful_feedback_count: 9,
        total_feedback_count: 11,
        generated_at: "2026-12-16T08:00:00Z",
      },
      memoriesByIncident: {
        [incA]: [
          {
            memory_reference_id: "44445555-6666-4777-8888-999900001111",
            operation: "retain",
            hindsight_document_id: "sentinel-fb-1",
            verified: true,
            summary: "Confirmed root cause retained.",
            created_at: "2026-12-16T06:00:00Z",
            incident_id: incA,
            service_name: "payment-service",
            confirmed_root_cause: "Connection leak",
            successful_fix: "Closed transaction",
            failed_fixes: ["Pod restart regressed"],
          },
        ],
      },
      incidentDetails: {
        [incA]: {
          incident_id: incA,
          organization_id: "550e8400-e29b-41d4-a716-446655440000",
          created_by: null,
          title: "Checkout 503",
          service_name: "payment-service",
          environment: "production",
          description: "Checkout outage",
          error_logs: "ERROR HikariPool",
          status: "resolved",
          reported_severity: "high",
          metadata: {},
          created_at: "2026-12-16T05:00:00Z",
          updated_at: "2026-12-16T06:00:00Z",
          latest_analysis: null,
          feedback_history: [
            {
              feedback_id: "fb-1",
              outcome: "resolved",
              failed_fixes: ["Pod restart regressed"], // Duplicate of retained memory ref
              recommendation_helpful: true,
              retained_in_memory: true,
              created_at: "2026-12-16T06:00:00Z",
            },
          ],
        },
        [incB]: {
          incident_id: incB,
          organization_id: "550e8400-e29b-41d4-a716-446655440000",
          created_by: null,
          title: "Auth 429 spike",
          service_name: "auth-gateway",
          environment: "production",
          description: "Auth outage",
          error_logs: "WARN 429",
          status: "open",
          reported_severity: "medium",
          metadata: {},
          created_at: "2026-12-16T07:00:00Z",
          updated_at: "2026-12-16T07:05:00Z",
          latest_analysis: null,
          feedback_history: [
            {
              feedback_id: "fb-2",
              outcome: "unresolved",
              failed_fixes: ["Increased cache TTL blindly"],
              recommendation_helpful: false,
              retained_in_memory: false,
              created_at: "2026-12-16T07:10:00Z",
            },
          ],
        },
      },
    });

    const html = renderToStaticMarkup(
      <MemoryRouter>
        <SentinelContext.Provider value={ctx}>
          <MemoryIntelligencePage />
        </SentinelContext.Provider>
      </MemoryRouter>,
    );
    expect(html).toContain("Pod restart regressed");
    expect(html).toContain("Retained in Hindsight");
    expect(html).toContain("Increased cache TTL blindly");
    expect(html).toContain("Persisted Feedback Only (Not Retained)");
    // Deduped: should appear exactly once
    expect(html.split("Pod restart regressed").length - 1).toBe(1);
    // L-03: org total from metrics displayed rather than loaded count 1
    expect(html).toContain(">14<");
    expect(html).toContain("Organization total");
  });

  it("H-03: selectLatestFeedback selects newest record regardless of chronological ordering", () => {
    const oldest: FeedbackRecord = {
      feedback_id: "old",
      outcome: "unresolved",
      confirmed_root_cause: "Old wrong guess",
      failed_fixes: [],
      recommendation_helpful: false,
      retained_in_memory: false,
      created_at: "2026-12-10T10:00:00Z",
    };
    const middle: FeedbackRecord = {
      feedback_id: "mid",
      outcome: "partially_resolved",
      confirmed_root_cause: "Intermediate cause",
      failed_fixes: [],
      recommendation_helpful: true,
      retained_in_memory: false,
      created_at: "2026-12-11T10:00:00Z",
    };
    const newest: FeedbackRecord = {
      feedback_id: "new",
      outcome: "resolved",
      confirmed_root_cause: "Actual final root cause",
      successful_fix: "Final fix",
      failed_fixes: [],
      recommendation_helpful: true,
      retained_in_memory: true,
      created_at: "2026-12-12T10:00:00Z",
    };

    expect(selectLatestFeedback([oldest, middle, newest])?.feedback_id).toBe("new");
    expect(selectLatestFeedback([newest, middle, oldest])?.feedback_id).toBe("new");
    expect(selectLatestFeedback([middle, newest, oldest])?.feedback_id).toBe("new");
    expect(selectLatestFeedback([])).toBeUndefined();

    const incId = "8a1c6f42-3b7e-4b64-9a41-61f49a7f1101";
    const html = renderToStaticMarkup(
      <MemoryRouter>
        <SentinelContext.Provider
          value={makeContext({
            selectedIncidentId: incId,
            incidents: [
              {
                incident_id: incId,
                title: "Order timeout",
                service_name: "order-api",
                environment: "production",
                severity: "high",
                status: "resolved",
                created_at: "2026-12-10T09:00:00Z",
                updated_at: "2026-12-12T10:00:00Z",
              },
            ],
            incidentDetails: {
              [incId]: {
                incident_id: incId,
                organization_id: "550e8400-e29b-41d4-a716-446655440000",
                created_by: null,
                title: "Order timeout",
                service_name: "order-api",
                environment: "production",
                description: "Orders timing out",
                error_logs: "ERROR timeout",
                reported_severity: "high",
                status: "resolved",
                metadata: {},
                created_at: "2026-12-10T09:00:00Z",
                updated_at: "2026-12-12T10:00:00Z",
                latest_analysis: null,
                feedback_history: [oldest, newest, middle],
              },
            },
          })}
        >
          <ReportsAnalyticsPage />
        </SentinelContext.Provider>
      </MemoryRouter>,
    );
    expect(html).toContain("Actual final root cause");
    expect(html).not.toContain("Old wrong guess");
  });

  it("M-03: cache pruning, 401/404 detection, and origin/banner resolution behave consistently", () => {
    expect(isUnauthorizedError(new SentinelApiError("expired", 401, "INVALID_TOKEN"))).toBe(true);
    expect(isUnauthorizedError(new SentinelApiError("missing", 404, "NOT_FOUND"))).toBe(false);
    expect(isNotFoundError(new SentinelApiError("missing", 404, "NOT_FOUND"))).toBe(true);

    // Complete list prunes deleted IDs
    const prunedComplete = pruneAndMergeIncidentCache(
      { "inc-1": "a", "inc-deleted": "stale" },
      { "inc-2": "b" },
      {
        activeIds: new Set(["inc-1", "inc-2"]),
        notFoundIds: new Set(),
        hasCompleteIncidentList: true,
      },
    );
    expect(prunedComplete).toEqual({ "inc-1": "a", "inc-2": "b" });

    // Partial paginated list keeps off-page IDs but drops explicit 404s
    const prunedPartial = pruneAndMergeIncidentCache(
      { "inc-page2": "keep", "inc-404": "drop" },
      {},
      {
        activeIds: new Set(["inc-1"]),
        notFoundIds: new Set(["inc-404"]),
        hasCompleteIncidentList: false,
      },
    );
    expect(prunedPartial).toEqual({ "inc-page2": "keep" });

    // Mixed live list + mock metrics still surfaces mock_adapter & warning
    const resolved = resolveDashboardOriginAndBanner(
      { origin: "live_backend", fallbackWarning: null },
      [{ origin: "mock_adapter", fallbackWarning: "Mock fallback active." }],
    );
    expect(resolved.origin).toBe("mock_adapter");
    expect(resolved.statusBanner).toBe("Mock fallback active.");

    const allLive = resolveDashboardOriginAndBanner(
      { origin: "live_backend", fallbackWarning: null },
      [{ origin: "live_backend", fallbackWarning: null }],
    );
    expect(allLive).toEqual({ origin: "live_backend", statusBanner: null });
  });

  it("M-05: MemoryComparisonPage differentiates failed, degraded, and completed states and shows recommended actions", () => {
    const incId = "8a1c6f42-3b7e-4b64-9a41-61f49a7f1101";
    const renderWith = (withoutMem: IncidentAnalysisResponse, withMem: IncidentAnalysisResponse) =>
      renderToStaticMarkup(
        <MemoryRouter>
          <SentinelContext.Provider
            value={makeContext({
              selectedIncidentId: incId,
              lastComparison: {
                incident_id: incId,
                without_memory: withoutMem,
                with_memory: withMem,
                observable_differences: {
                  recalled_memory_count: withMem.recalled_memories.length,
                  evidence_reference_count: withMem.evidence_references.length,
                  had_reflection_insight: false,
                },
                generated_at: "2026-12-16T08:00:00Z",
              },
            })}
          >
            <MemoryComparisonPage />
          </SentinelContext.Provider>
        </MemoryRouter>,
      );

    const failedHtml = renderWith(
      makeAnalysis({ analysis_status: "failed", recommended_actions: [] }),
      makeAnalysis({ analysis_status: "failed", memory_enabled: true, recommended_actions: [] }),
    );
    expect(failedHtml).toContain("Stateless AI Analysis Failed");
    expect(failedHtml).toContain("Memory-Enabled AI Analysis Failed");
    expect(failedHtml).not.toContain("0 Historical Records Retrieved");
    expect(failedHtml).not.toContain("Hindsight Memory executed cleanly");

    const degradedHtml = renderWith(
      makeAnalysis({ analysis_status: "completed" }),
      makeAnalysis({
        analysis_status: "degraded_no_memory",
        memory_enabled: true,
        recommended_actions: [
          {
            step: 1,
            action: "Rollback v2.14.3 deployment",
            risk_level: "requires_engineer_approval",
            source: "groq_reasoning",
          },
        ],
      }),
    );
    expect(degradedHtml).toContain("Hindsight Memory Unavailable (Degraded Mode)");
    expect(degradedHtml).not.toContain("Hindsight Memory executed cleanly");
    expect(degradedHtml).toContain("Rollback v2.14.3 deployment");
    expect(degradedHtml).toContain("Approval Required");
  });

  it("H-04 client: forwards Idempotency-Key header, encodes path IDs, and enforces mock idempotency", async () => {
    const client = new HttpSentinelApiClient("https://api.example.com", () => "jwt-tok");
    const httpAny = (client as unknown as { http: { post: ReturnType<typeof vi.fn>; get: ReturnType<typeof vi.fn> } }).http;
    const postSpy = vi.spyOn(httpAny, "post").mockResolvedValueOnce({
      data: {
        incident_id: "inc-1",
        organization_id: "org-1",
        created_by: null,
        title: "t",
        service_name: "s",
        environment: "production",
        description: "desc long enough",
        error_logs: "err",
        reported_severity: "high",
        status: "open",
        metadata: {},
        created_at: "2026-12-16T08:00:00Z",
        updated_at: "2026-12-16T08:00:00Z",
      },
    });
    await client.createIncident(
      {
        organization_id: "org-1",
        title: "t",
        service_name: "s",
        environment: "production",
        description: "desc long enough",
        error_logs: "err",
      },
      { idempotencyKey: "inc-key-42" },
    );
    expect(postSpy).toHaveBeenCalledWith(
      "/api/v1/incidents",
      expect.anything(),
      { headers: { "Idempotency-Key": "inc-key-42" } },
    );

    const getSpy = vi.spyOn(httpAny, "get").mockResolvedValueOnce({
      data: { incident_id: "a/b" },
    });
    await client.getIncidentDetail("a/b");
    expect(getSpy).toHaveBeenCalledWith("/api/v1/incidents/a%2Fb");

    // Mock idempotency replay + nested metadata conflict detection
    const mock = new MockSentinelApiClient();
    const basePayload = {
      organization_id: "550e8400-e29b-41d4-a716-446655440000",
      title: "Mock outage",
      service_name: "payment-service",
      environment: "production" as const,
      description: "Testing idempotent creation in mock adapter.",
      error_logs: "ERROR timeout",
      metadata: { version: "v1.0.0" },
    };
    const first = await mock.createIncident(basePayload, { idempotencyKey: "m-key-1" });
    const second = await mock.createIncident(basePayload, { idempotencyKey: "m-key-1" });
    expect(second.incident_id).toBe(first.incident_id);
    await expect(
      mock.createIncident(
        { ...basePayload, metadata: { version: "v2.0.0" } },
        { idempotencyKey: "m-key-1" },
      ),
    ).rejects.toMatchObject({ status: 409, code: "IDEMPOTENCY_CONFLICT" });
  });

  it("M-08: frontend/vercel.json sets baseline security headers and safe CSP", () => {
    const cfg = vercelConfig as {
      headers?: Array<{ source: string; headers: Array<{ key: string; value: string }> }>;
      rewrites?: Array<{ source: string; destination: string }>;
    };
    const headerList = cfg.headers?.[0]?.headers ?? [];
    const headerMap = new Map(headerList.map((h) => [h.key, h.value]));

    expect(headerMap.get("X-Content-Type-Options")).toBe("nosniff");
    expect(headerMap.get("X-Frame-Options")).toBe("DENY");
    expect(headerMap.get("Referrer-Policy")).toBe("strict-origin-when-cross-origin");
    expect(headerMap.get("Strict-Transport-Security")).toContain("max-age=");
    const csp = headerMap.get("Content-Security-Policy") ?? "";
    expect(csp).toContain("default-src 'self'");
    expect(csp).toContain("script-src 'self'");
    expect(csp).not.toContain("'unsafe-eval'");
    expect(csp).toContain("https://fonts.googleapis.com");
    expect(csp).toContain("https://fonts.gstatic.com");
    expect(csp).toContain("frame-ancestors 'none'");
    expect(cfg.rewrites?.[0]?.destination).toBe("/index.html");
  });

  it("L-01: AuthPage renders non-misleading status when unconfigured", async () => {
    vi.stubEnv("VITE_SUPABASE_URL", "");
    vi.stubEnv("VITE_SUPABASE_ANON_KEY", "");
    vi.stubEnv("VITE_ENABLE_MOCK_FALLBACK", "true");
    vi.resetModules();
    try {
      const { AuthPage: IsolatedAuthPage } = await import("../src/pages/AuthPage");
      const { SentinelContext: IsolatedSentinelContext } = await import(
        "../src/hooks/useSentinelStore"
      );
      const html = renderToStaticMarkup(
        <MemoryRouter>
          <IsolatedSentinelContext.Provider value={makeContext({ user: null })}>
            <IsolatedAuthPage />
          </IsolatedSentinelContext.Provider>
        </MemoryRouter>,
      );
      // With Supabase explicitly unconfigured and non-prod mock fallback enabled -> Local Development Mode
      expect(html).toContain("Local Development Mode");
    } finally {
      vi.unstubAllEnvs();
    }
  });
});
