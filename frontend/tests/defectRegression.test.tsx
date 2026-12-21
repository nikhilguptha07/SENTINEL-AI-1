import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";
import App from "../src/App";
import { AppProviders } from "../src/app/providers";
import { AppShell } from "../src/components/layout/AppShell";
import { ProtectedRoute } from "../src/features/authentication";
import { SentinelContext, type SentinelContextValue } from "../src/hooks/useSentinelStore";
import {
  createDemoOperatorProfile,
  isAuthorizedSession,
  isDemoAuthAllowed,
  isMockFallbackAllowed,
  sanitizeRedirectPath,
  shouldTriggerProtectedFetch,
} from "../src/lib/supabase";
import { AuthPage } from "../src/pages/AuthPage";
import { buildAnalyzeIncidentPayload } from "../src/services/sentinelService";

const PAGE_FILES = import.meta.glob<string>("../src/pages/**/*.tsx", {
  query: "?raw",
  import: "default",
  eager: true,
});

function createMockContextValue(
  overrides: Partial<SentinelContextValue> = {},
): SentinelContextValue {
  return {
    activePage: "overview",
    setActivePage: () => {},
    user: null,
    userRole: null,
    organizations: [],
    switchOrganization: () => {},
    orgContextStatus: "idle",
    orgContextMessage: null,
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

describe("Defect Remediation Regression Tests (FE-INT-01, FE-AUTH-01, FE-AUTH-02)", () => {
  it("FE-INT-01: enforces valid API contract bounds on stateless analysis requests", () => {
    expect(buildAnalyzeIncidentPayload({ memoryEnabled: false })).toEqual({
      memory_enabled: false,
      include_reflect: false,
      max_recalled_memories: 5,
    });

    // Even if caller passes invalid 0 or true for reflect while memory is OFF, helper enforces contract
    expect(
      buildAnalyzeIncidentPayload({
        memoryEnabled: false,
        includeReflect: true,
        maxRecalledMemories: 0,
      }),
    ).toEqual({
      memory_enabled: false,
      include_reflect: false,
      max_recalled_memories: 1,
    });

    expect(
      buildAnalyzeIncidentPayload({
        memoryEnabled: true,
        includeReflect: true,
        maxRecalledMemories: 5,
      }),
    ).toEqual({
      memory_enabled: true,
      include_reflect: true,
      max_recalled_memories: 5,
    });

    // Verify no page component sends max_recalled_memories: 0
    for (const [filePath, source] of Object.entries(PAGE_FILES)) {
      expect(source, `${filePath} must not hardcode max_recalled_memories: 0`).not.toMatch(
        /max_recalled_memories:\s*0\b/,
      );
    }
  });

  it("FE-AUTH-01: displays neutral loading UI during auth initialization without exposing AppShell", () => {
    const html = renderToStaticMarkup(
      <MemoryRouter initialEntries={["/dashboard"]}>
        <SentinelContext.Provider value={createMockContextValue({ authLoading: true, user: null })}>
          <ProtectedRoute>
            <AppShell>
              <div>Protected Telemetry</div>
            </AppShell>
          </ProtectedRoute>
        </SentinelContext.Provider>
      </MemoryRouter>,
    );

    expect(html).toContain("auth-initializing");
    expect(html).toContain("Verifying operator session");
    expect(html).not.toContain("Protected Telemetry");
    expect(html).not.toContain("Primary Navigation");
  });

  it("FE-AUTH-01: blocks unauthorized access to all console routes cleanly", async () => {
    vi.stubEnv("VITE_SUPABASE_URL", "");
    vi.stubEnv("VITE_SUPABASE_ANON_KEY", "");
    vi.stubEnv("VITE_ENABLE_MOCK_FALLBACK", "false");
    vi.resetModules();
    try {
      const { default: IsolatedApp } = await import("../src/App");
      const protectedPaths = [
        "/dashboard",
        "/incidents/new",
        "/analysis",
        "/history",
        "/memory",
        "/compare",
        "/feedback",
        "/response",
        "/simulations",
        "/settings",
      ];

      for (const path of protectedPaths) {
        const html = renderToStaticMarkup(<IsolatedApp initialPath={path} />);
        expect(html, `Unauthenticated render of ${path} must redirect rather than expose console`).toBe("");
      }
    } finally {
      vi.unstubAllEnvs();
    }
  });

  it("FE-AUTH-01: preserves safe internal redirect targets and rejects open redirects", () => {
    expect(sanitizeRedirectPath("/compare")).toBe("/compare");
    expect(sanitizeRedirectPath("/incidents/new?service=payment-service")).toBe(
      "/incidents/new?service=payment-service",
    );
    expect(sanitizeRedirectPath("https://evil.example/phish")).toBe("/dashboard");
    expect(sanitizeRedirectPath("//evil.example")).toBe("/dashboard");
    expect(sanitizeRedirectPath("\\evil")).toBe("/dashboard");
    expect(sanitizeRedirectPath("/auth?redirect=/dashboard")).toBe("/dashboard");
    expect(sanitizeRedirectPath("")).toBe("/dashboard");
  });

  it("FE-AUTH-01: grants protected route access for valid authenticated operator and blocks revoked/missing tokens", () => {
    const validUser = {
      id: "aaaa1111-1111-4111-8111-111111111111",
      email: "operator@sentinel-ai.local",
      fullName: "Operator One",
      organizationId: "550e8400-e29b-41d4-a716-446655440000",
      organizationName: "SENTINEL Org A",
      authSource: "supabase" as const,
      accessToken: "valid-jwt-token",
    };

    const allowedHtml = renderToStaticMarkup(
      <MemoryRouter initialEntries={["/dashboard"]}>
        <SentinelContext.Provider value={createMockContextValue({ user: validUser })}>
          <ProtectedRoute>
            <div>Authenticated Workspace</div>
          </ProtectedRoute>
        </SentinelContext.Provider>
      </MemoryRouter>,
    );
    expect(allowedHtml).toContain("Authenticated Workspace");

    // Token missing or expired session must fail authorization check and show expired vault state
    const missingTokenUser = { ...validUser, accessToken: "" };
    expect(isAuthorizedSession(missingTokenUser, false)).toBe(false);

    const expiredAuthHtml = renderToStaticMarkup(
      <MemoryRouter initialEntries={["/auth?reason=session_expired&redirect=%2Fcompare"]}>
        <Routes>
          <Route
            path="/auth"
            element={
              <SentinelContext.Provider
                value={createMockContextValue({
                  user: null,
                  sessionExpired: true,
                  authError: "Your operator session expired or was revoked.",
                })}
              >
                <AuthPage />
              </SentinelContext.Provider>
            }
          />
        </Routes>
      </MemoryRouter>,
    );
    expect(expiredAuthHtml).toContain("Session expired");
    expect(expiredAuthHtml).toContain("Your operator session expired or was revoked.");
  });

  it("FE-AUTH-01 & FE-AUTH-02: mock fallback alone never grants auth and production blocks demo auth", () => {
    // Enabling mock fallback leaves null user unauthorized
    expect(isMockFallbackAllowed({ PROD: false, VITE_ENABLE_MOCK_FALLBACK: "true" })).toBe(true);
    expect(isAuthorizedSession(null, true)).toBe(false);

    // Production builds unconditionally disable both mock fallback and demo auth
    expect(
      isMockFallbackAllowed({ PROD: true, VITE_ENABLE_MOCK_FALLBACK: "true" }),
    ).toBe(false);
    expect(
      isDemoAuthAllowed({
        PROD: true,
        VITE_ENABLE_MOCK_FALLBACK: "true",
        VITE_ENABLE_DEMO_AUTH: "true",
      }),
    ).toBe(false);

    // Explicit dev demo opt-out disables demo authentication even if mock fallback is enabled
    expect(
      isDemoAuthAllowed({
        PROD: false,
        VITE_ENABLE_MOCK_FALLBACK: "true",
        VITE_ENABLE_DEMO_AUTH: "false",
      }),
    ).toBe(false);

    const demoProfile = createDemoOperatorProfile();
    expect(isAuthorizedSession(demoProfile, false)).toBe(false);
    expect(isAuthorizedSession(demoProfile, true)).toBe(true);
  });

  it("FE-AUTH-02: public / and /auth render cleanly without triggering network fetches or action notices", () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    const validUser = {
      id: "aaaa1111-1111-4111-8111-111111111111",
      email: "operator@sentinel-ai.local",
      fullName: "Operator One",
      organizationId: "550e8400-e29b-41d4-a716-446655440000",
      organizationName: "SENTINEL Org A",
      authSource: "supabase" as const,
      accessToken: "valid-jwt-token",
    };

    expect(
      shouldTriggerProtectedFetch({ authLoading: true, user: validUser, demoAuthAllowed: false }),
    ).toBe(false);
    expect(
      shouldTriggerProtectedFetch({ authLoading: false, user: null, demoAuthAllowed: true }),
    ).toBe(false);
    expect(
      shouldTriggerProtectedFetch({
        authLoading: false,
        user: createDemoOperatorProfile(),
        demoAuthAllowed: false,
      }),
    ).toBe(false);
    expect(
      shouldTriggerProtectedFetch({
        authLoading: false,
        user: createDemoOperatorProfile(),
        demoAuthAllowed: true,
      }),
    ).toBe(true);
    expect(
      shouldTriggerProtectedFetch({ authLoading: false, user: validUser, demoAuthAllowed: false }),
    ).toBe(true);

    const landingHtml = renderToStaticMarkup(<App initialPath="/" />);
    expect(landingHtml).toContain("Turn every incident into intelligence.");
    expect(landingHtml).not.toContain("Operation Notice");

    const authRouteHtml = renderToStaticMarkup(<App initialPath="/auth" />);
    expect(authRouteHtml).toContain("Loading SENTINEL module");

    const authHtml = renderToStaticMarkup(
      <MemoryRouter initialEntries={["/auth"]}>
        <AppProviders>
          <AuthPage />
        </AppProviders>
      </MemoryRouter>,
    );
    expect(authHtml).toContain("Sign in to SENTINEL");
    expect(authHtml).not.toContain("Operation Notice");

    expect(fetchSpy).not.toHaveBeenCalled();
    fetchSpy.mockRestore();
  });
});
