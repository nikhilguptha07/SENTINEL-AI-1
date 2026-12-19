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
  RealtimeConnectionState,
  SubmitFeedbackRequest,
  SubmitFeedbackResponse,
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
  | "auth"
  | "settings";

export interface SentinelContextValue {
  activePage: AppPage;
  setActivePage: (page: AppPage) => void;
  user: AuthUserProfile | null;
  userRole: string | null;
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
  refreshDashboard: () => Promise<void>;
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
  resetMockDemo: () => Promise<void>;
}

export const SentinelContext = createContext<SentinelContextValue | null>(null);

export function useSentinelStore(): SentinelContextValue {
  const ctx = useContext(SentinelContext);
  if (!ctx) {
    throw new Error("useSentinelStore must be used inside SentinelProvider");
  }
  return ctx;
}
