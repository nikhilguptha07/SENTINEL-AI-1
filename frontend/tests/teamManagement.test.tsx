import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { describe, expect, it } from "vitest";
import {
  activeOrgPrefKeyForUser,
  hasOrgFetchMismatch,
  readPreferredOrgIdForUser,
  resolveSelectedMembership,
  writePreferredOrgIdForUser,
} from "@/hooks/orgContextUtils";
import { SentinelContext, type SentinelContextValue } from "@/hooks/useSentinelStore";
import { buildSignUpMetadata } from "@/lib/supabase";
import { AcceptInvitePage } from "@/pages/AcceptInvitePage";
import { TeamManagementPage } from "@/pages/TeamManagementPage";

const ORG_A = "550e8400-e29b-41d4-a716-446655440000";
const ORG_B = "660e8400-e29b-41d4-a716-446655440001";

function makeContext(overrides: Partial<SentinelContextValue> = {}): SentinelContextValue {
  return {
    activePage: "team",
    setActivePage: () => {},
    user: {
      id: "11111111-1111-4111-8111-111111111111",
      email: "owner@sentinel.io",
      fullName: "Org Owner",
      organizationId: ORG_A,
      organizationName: "Acme Ops",
      authSource: "supabase",
      accessToken: "jwt-token",
    },
    userRole: "owner",
    organizations: [
      {
        organization_id: ORG_A,
        name: "Acme Ops",
        role: "owner",
        is_demo: false,
        hindsight_bank_id: `sentinel-org-${ORG_A}`,
      },
      {
        organization_id: ORG_B,
        name: "Beta Response",
        role: "member",
        is_demo: false,
        hindsight_bank_id: `sentinel-org-${ORG_B}`,
      },
    ],
    switchOrganization: () => {},
    orgContextStatus: "resolved",
    orgContextMessage: null,
    hindsightBankId: `sentinel-org-${ORG_A}`,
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

describe("TeamManagementPage & Organization Invitations", () => {
  it("renders owner invite controls, org switcher, and member role option", () => {
    const html = renderToStaticMarkup(
      <MemoryRouter initialEntries={["/team"]}>
        <SentinelContext.Provider value={makeContext({ userRole: "owner" })}>
          <TeamManagementPage />
        </SentinelContext.Provider>
      </MemoryRouter>,
    );
    expect(html).toContain("Acme Ops");
    expect(html).toContain("Invite Team Member");
    expect(html).toContain("Member (Engineer / Analyst)");
    expect(html).toContain("Admin");
    expect(html).toContain("Pending Invitations");
    expect(html).toContain("Beta Response (member)");
  });

  it("hides admin role option when signed in as admin and hides invite controls for ordinary member", () => {
    const adminHtml = renderToStaticMarkup(
      <MemoryRouter initialEntries={["/team"]}>
        <SentinelContext.Provider value={makeContext({ userRole: "admin" })}>
          <TeamManagementPage />
        </SentinelContext.Provider>
      </MemoryRouter>,
    );
    expect(adminHtml).toContain("Invite Team Member");
    expect(adminHtml).not.toContain('<option value="admin">Admin</option>');

    const memberHtml = renderToStaticMarkup(
      <MemoryRouter initialEntries={["/team"]}>
        <SentinelContext.Provider value={makeContext({ userRole: "member" })}>
          <TeamManagementPage />
        </SentinelContext.Provider>
      </MemoryRouter>,
    );
    expect(memberHtml).not.toContain("Invite Team Member");
    expect(memberHtml).not.toContain("Pending Invitations");
    expect(memberHtml).toContain("Read-only roster");
  });

  it("renders missing_membership guidance instead of fake team controls", () => {
    const html = renderToStaticMarkup(
      <MemoryRouter initialEntries={["/team"]}>
        <SentinelContext.Provider
          value={makeContext({ orgContextStatus: "missing_membership", userRole: null })}
        >
          <TeamManagementPage />
        </SentinelContext.Provider>
      </MemoryRouter>,
    );
    expect(html).toContain("Organization Membership Required");
    expect(html).not.toContain("Invite Team Member");
  });

  it("renders AcceptInvitePage sign-in/sign-up links carrying redirect and invite token", () => {
    const token = "abcdefghijklmnopqrstuvwx1234567890";
    const html = renderToStaticMarkup(
      <MemoryRouter initialEntries={[`/invite/${token}`]}>
        <SentinelContext.Provider value={makeContext({ user: null })}>
          <Routes>
            <Route path="/invite/:token" element={<AcceptInvitePage />} />
          </Routes>
        </SentinelContext.Provider>
      </MemoryRouter>,
    );
    expect(html).toContain("Sign In to Accept");
    expect(html).toContain("Create Account to Accept");
    expect(html).toContain("without creating a new workspace");
  });

  it("renders AcceptInvitePage acceptance CTA for signed-in user and rejects truncated tokens", () => {
    const validToken = "abcdefghijklmnopqrstuvwx1234567890";
    const signedInHtml = renderToStaticMarkup(
      <MemoryRouter initialEntries={[`/invite/${validToken}`]}>
        <SentinelContext.Provider value={makeContext()}>
          <Routes>
            <Route path="/invite/:token" element={<AcceptInvitePage />} />
          </Routes>
        </SentinelContext.Provider>
      </MemoryRouter>,
    );
    expect(signedInHtml).toContain("Accept Invitation");
    expect(signedInHtml).toContain("owner@sentinel.io");

    const invalidHtml = renderToStaticMarkup(
      <MemoryRouter initialEntries={["/invite/short"]}>
        <SentinelContext.Provider value={makeContext()}>
          <Routes>
            <Route path="/invite/:token" element={<AcceptInvitePage />} />
          </Routes>
        </SentinelContext.Provider>
      </MemoryRouter>,
    );
    expect(invalidHtml).toContain("Invalid Invitation Link");
  });

  it("includes invite_token in signup metadata and never attaches demo org when invited", () => {
    const meta = buildSignUpMetadata({
      fullName: "Invited Engineer",
      joinDemoOrg: true,
      inviteToken: "secure-invite-token-value-123456",
      envOverride: { PROD: false, VITE_ENABLE_DEMO_AUTH: "true" },
    });
    expect(meta.invite_token).toBe("secure-invite-token-value-123456");
    expect(meta.organization_id).toBeUndefined();
    expect(meta.is_demo).toBe(false);
  });

  it("renders Create Personal Workspace recovery CTA on missing_membership", () => {
    const html = renderToStaticMarkup(
      <MemoryRouter initialEntries={["/team"]}>
        <SentinelContext.Provider
          value={makeContext({ orgContextStatus: "missing_membership", userRole: null })}
        >
          <TeamManagementPage />
        </SentinelContext.Provider>
      </MemoryRouter>,
    );
    expect(html).toContain("Create Personal Workspace (Recovery Path)");
    expect(html).toContain("Create Personal Workspace");
  });

  it("scopes preferred org storage per user, clears legacy key on write/sign-out, and detects org fetch mismatch", () => {
    const store = new Map<string, string>();
    const prevWindow = (globalThis as { window?: unknown }).window;
    (globalThis as { window?: unknown }).window = {
      localStorage: {
        getItem: (k: string) => store.get(k) ?? null,
        setItem: (k: string, v: string) => {
          store.set(k, v);
        },
        removeItem: (k: string) => {
          store.delete(k);
        },
      },
    };
    try {
      store.set("sentinel.active_org_id.v1", ORG_A);
      writePreferredOrgIdForUser("user-a", ORG_B);
      expect(store.has("sentinel.active_org_id.v1")).toBe(false);
      expect(store.get(activeOrgPrefKeyForUser("user-a"))).toBe(ORG_B);
      expect(readPreferredOrgIdForUser("user-a")).toBe(ORG_B);
      expect(readPreferredOrgIdForUser("user-b")).toBeNull();

      writePreferredOrgIdForUser("user-a", null);
      expect(readPreferredOrgIdForUser("user-a")).toBeNull();

      expect(hasOrgFetchMismatch(ORG_A, ORG_B)).toBe(true);
      expect(hasOrgFetchMismatch(ORG_B, ORG_B)).toBe(false);
      expect(hasOrgFetchMismatch(undefined, ORG_B)).toBe(false);

      const resolved = resolveSelectedMembership(
        [
          {
            organization_id: ORG_A,
            name: "Org A",
            role: "owner",
            is_demo: false,
            hindsight_bank_id: `sentinel-org-${ORG_A}`,
          },
          {
            organization_id: ORG_B,
            name: "Org B",
            role: "member",
            is_demo: false,
            hindsight_bank_id: `sentinel-org-${ORG_B}`,
          },
        ],
        ORG_A,
        ORG_B,
      );
      expect(resolved?.organization_id).toBe(ORG_B);
    } finally {
      (globalThis as { window?: unknown }).window = prevWindow;
    }
  });
});
