import { createContext, useContext } from "react";
import type { AuthUserProfile } from "@/lib/supabase";
import type {
  AdapterMode,
  AnalyzeIncidentRequest,
  CreateIncidentRequest,
  DataSourceOrigin,
  DemoCompareResponse,
  HealthResponse,
  IncidentAnalysisResponse,
  IncidentDetailResponse,
  IncidentMemoriesResponse,
  IncidentSummaryItem,
  MemoryReferenceItem,
  MessageProcessRequest,
  MessageProcessResponse,
  OperationalMetricsResponse,
  OrgContextStatus,
  OrganizationInvitationItem,
  OrganizationInvitationsResponse,
  OrganizationMemberItem,
  OrganizationMembersResponse,
  OrganizationMembershipItem,
  OrganizationMemoryStatusFetchResult,
  AcceptInvitationResponse,
  CreateInvitationRequest,
  CreateInvitationResponse,
  InviteableRole,
  RealtimeConnectionState,
  RemoveMemberResponse,
  SubmitFeedbackRequest,
  SubmitFeedbackResponse,
  UpdateMemberRoleResponse,
} from "@/types/api";

export type AppPage =
  | "overview"
  | "submit"
  | "analysis"
  | "history"
  | "memory"
  | "compare"
  | "feedback"
  | "response"
  | "monitoring"
  | "ai-analyst"
  | "assets"
  | "reports"
  | "simulations"
  | "team"
  | "auth"
  | "settings";

export interface SentinelContextValue {
  activePage: AppPage;
  setActivePage: (page: AppPage) => void;
  user: AuthUserProfile | null;
  userRole: string | null;
  organizations: OrganizationMembershipItem[];
  switchOrganization: (organizationId: string) => void;
  orgContextStatus: OrgContextStatus;
  orgContextMessage: string | null;
  hindsightBankId: string | null;
  realtimeStatus: RealtimeConnectionState;
  realtimeLastEventAt: string | null;
  realtimeEventCount: number;
  realtimeError: string | null;
  authLoading: boolean;
  authError: string | null;
  sessionExpired: boolean;
  signInWithEmail: (email: string, password: string) => Promise<boolean>;
  signUpWithEmail: (
    email: string,
    password: string,
    fullName: string,
    organizationName?: string,
    joinDemoOrg?: boolean,
    inviteToken?: string,
  ) => Promise<boolean>;
  continueInDemoMode: (email?: string, roleLabel?: string) => boolean;
  signOut: () => Promise<void>;
  adapterMode: AdapterMode;
  setAdapterMode: (mode: AdapterMode) => void;
  dataOrigin: DataSourceOrigin;
  backendHealth: HealthResponse | null;
  statusBanner: string | null;
  incidents: IncidentSummaryItem[];
  incidentDetails: Record<string, IncidentDetailResponse>;
  memoriesByIncident: Record<string, MemoryReferenceItem[]>;
  memoryBankIdByIncident: Record<string, string>;
  liveMemoryByIncident: Record<string, IncidentMemoriesResponse>;
  metrics: OperationalMetricsResponse | null;
  selectedIncidentId: string;
  setSelectedIncidentId: (incidentId: string) => void;
  lastComparison: DemoCompareResponse | null;
  loadingData: boolean;
  actionLoading: boolean;
  actionError: string | null;
  clearActionError: () => void;
  refreshDashboard: (targetOrgIdOverride?: string) => Promise<void>;
  loadIncidentDetail: (incidentId: string) => Promise<IncidentDetailResponse | null>;
  refreshIncidentMemories: (
    incidentId: string,
    refresh?: boolean,
  ) => Promise<IncidentMemoriesResponse | null>;
  createIncident: (
    payload: Omit<CreateIncidentRequest, "organization_id">,
    options?: { idempotencyKey?: string },
  ) => Promise<IncidentDetailResponse | null>;
  runAnalysis: (
    incidentId: string,
    payload: AnalyzeIncidentRequest,
  ) => Promise<IncidentAnalysisResponse | null>;
  processUserMessage: (
    payload: MessageProcessRequest,
    options?: { idempotencyKey?: string },
  ) => Promise<MessageProcessResponse | null>;
  runComparison: (incidentId: string, includeReflect: boolean) => Promise<DemoCompareResponse | null>;
  submitFeedback: (
    incidentId: string,
    payload: SubmitFeedbackRequest,
  ) => Promise<SubmitFeedbackResponse | null>;
  listOrganizationMembers: (
    organizationId?: string,
  ) => Promise<OrganizationMembersResponse | null>;
  listInvitations: (
    organizationId?: string,
  ) => Promise<OrganizationInvitationsResponse | null>;
  createInvitation: (
    payload: CreateInvitationRequest,
    organizationId?: string,
  ) => Promise<CreateInvitationResponse | null>;
  revokeInvitation: (
    invitationId: string,
    organizationId?: string,
  ) => Promise<OrganizationInvitationItem | null>;
  acceptInvitation: (token: string) => Promise<AcceptInvitationResponse | null>;
  updateMemberRole: (
    memberUserId: string,
    role: InviteableRole,
    organizationId?: string,
  ) => Promise<UpdateMemberRoleResponse | null>;
  removeMember: (
    memberUserId: string,
    organizationId?: string,
  ) => Promise<RemoveMemberResponse | null>;
  createPersonalWorkspace: (name?: string) => Promise<OrganizationMembershipItem | null>;
  getOrganizationMemoryStatus: (
    organizationId?: string,
  ) => Promise<OrganizationMemoryStatusFetchResult>;
  resetMockDemo: () => Promise<void>;
}

export type { OrganizationMemberItem };

export const SentinelContext = createContext<SentinelContextValue | null>(null);

export function useSentinelStore(): SentinelContextValue {
  const ctx = useContext(SentinelContext);
  if (!ctx) {
    throw new Error("useSentinelStore must be used inside SentinelProvider");
  }
  return ctx;
}
