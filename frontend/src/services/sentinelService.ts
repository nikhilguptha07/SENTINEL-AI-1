import {
  type CreateIncidentOptions,
  HttpSentinelApiClient,
  type ListIncidentsParams,
  type SentinelApiClient,
  SentinelApiError,
} from "@/services/apiClient";
import { MockSentinelApiClient } from "@/services/mockApiAdapter";
import type {
  AcceptInvitationResponse,
  AdapterMode,
  AnalyzeIncidentRequest,
  AuthContextResponse,
  CreateIncidentRequest,
  CreateInvitationRequest,
  CreateInvitationResponse,
  DataSourceOrigin,
  DemoCompareRequest,
  DemoCompareResponse,
  HealthResponse,
  Incident,
  IncidentAnalysisResponse,
  IncidentDetailResponse,
  IncidentListResponse,
  IncidentMemoriesResponse,
  MessageProcessRequest,
  MessageProcessResponse,
  OperationalMetricsResponse,
  OrganizationInvitationItem,
  OrganizationInvitationsResponse,
  OrganizationMembershipItem,
  OrganizationMemoryStatusResponse,
  OrganizationMembersResponse,
  RemoveMemberResponse,
  SubmitFeedbackRequest,
  SubmitFeedbackResponse,
  UpdateMemberRoleRequest,
  UpdateMemberRoleResponse,
} from "@/types/api";

export interface ServiceCallResult<T> {
  data: T;
  origin: DataSourceOrigin;
  fallbackWarning: string | null;
}

/**
 * Construct a backend-contract-valid analysis payload (docs/API_CONTRACT.md).
 * Ensures `max_recalled_memories` stays within [1, 20] and `include_reflect` is false when memory is OFF.
 */
export function buildAnalyzeIncidentPayload({
  memoryEnabled,
  includeReflect = memoryEnabled,
  maxRecalledMemories = 5,
}: {
  memoryEnabled: boolean;
  includeReflect?: boolean;
  maxRecalledMemories?: number;
}): AnalyzeIncidentRequest {
  const boundedMax = Math.min(20, Math.max(1, Math.trunc(maxRecalledMemories)));
  return {
    memory_enabled: memoryEnabled,
    include_reflect: memoryEnabled ? includeReflect : false,
    max_recalled_memories: boundedMax,
  };
}

/**
 * Coordinates switching cleanly between the live FastAPI backend and the mock API adapter.
 * In `auto` mode, probes the live backend first and falls back to the mock adapter only if
 * the backend is unreachable or returns a 404/501 stub error while Venky implements endpoints.
 */
export class SentinelService {
  private readonly liveClient: HttpSentinelApiClient;
  readonly mockClient: MockSentinelApiClient;
  private readonly allowMockFallback: boolean;
  private mode: AdapterMode;

  constructor(
    baseUrl: string,
    getAccessToken: () => string | null,
    initialMode: AdapterMode = "auto",
    allowMockFallback = true,
  ) {
    this.liveClient = new HttpSentinelApiClient(baseUrl, getAccessToken);
    this.mockClient = new MockSentinelApiClient();
    this.allowMockFallback = allowMockFallback;
    this.mode = !allowMockFallback && initialMode !== "live" ? "live" : initialMode;
  }

  getMode(): AdapterMode {
    return this.mode;
  }

  setMode(mode: AdapterMode): void {
    if (!this.allowMockFallback && mode !== "live") {
      this.mode = "live";
      return;
    }
    this.mode = mode;
  }

  private shouldFallback(error: unknown, isMutation = false): boolean {
    if (!this.allowMockFallback || this.mode !== "auto") return false;
    if (!(error instanceof SentinelApiError)) return !isMutation;
    if (error.code === "CONFIG_ERROR") return false;
    // Never silently fake a failed backend mutation with mock adapter state.
    if (isMutation) {
      return false;
    }
    // Network unreachable, method mismatch from an unrelated local host,
    // or unimplemented backend endpoint while developing locally.
    return (
      error.status === 0 ||
      error.status === 405 ||
      error.status === 501 ||
      error.status >= 502
    );
  }

  private async execute<T>(
    operation: (client: SentinelApiClient) => Promise<T>,
    options: { isMutation?: boolean } = {},
  ): Promise<ServiceCallResult<T>> {
    if (this.mode === "mock" && this.allowMockFallback) {
      return {
        data: await operation(this.mockClient),
        origin: "mock_adapter",
        fallbackWarning: null,
      };
    }

    try {
      const data = await operation(this.liveClient);
      return {
        data,
        origin: "live_backend",
        fallbackWarning: null,
      };
    } catch (error) {
      if (this.shouldFallback(error, options.isMutation)) {
        const data = await operation(this.mockClient);
        return {
          data,
          origin: "mock_adapter",
          fallbackWarning:
            "Backend API endpoint unavailable — displaying labeled Mock Demo Adapter data.",
        };
      }
      throw error;
    }
  }

  getHealth(): Promise<ServiceCallResult<HealthResponse>> {
    return this.execute((c) => c.getHealth());
  }

  getAuthContext(): Promise<ServiceCallResult<AuthContextResponse>> {
    return this.execute((c) => c.getAuthContext());
  }

  processMessage(
    payload: MessageProcessRequest,
    options?: CreateIncidentOptions,
  ): Promise<ServiceCallResult<MessageProcessResponse>> {
    return this.execute((c) => c.processMessage(payload, options), { isMutation: true });
  }

  listIncidents(params?: ListIncidentsParams): Promise<ServiceCallResult<IncidentListResponse>> {
    return this.execute((c) => c.listIncidents(params));
  }

  getIncidentDetail(incidentId: string): Promise<ServiceCallResult<IncidentDetailResponse>> {
    return this.execute((c) => c.getIncidentDetail(incidentId));
  }

  createIncident(
    payload: CreateIncidentRequest,
    options?: CreateIncidentOptions,
  ): Promise<ServiceCallResult<Incident>> {
    return this.execute((c) => c.createIncident(payload, options), { isMutation: true });
  }

  analyzeIncident(
    incidentId: string,
    payload: AnalyzeIncidentRequest,
  ): Promise<ServiceCallResult<IncidentAnalysisResponse>> {
    return this.execute((c) => c.analyzeIncident(incidentId, payload), { isMutation: true });
  }

  submitFeedback(
    incidentId: string,
    payload: SubmitFeedbackRequest,
  ): Promise<ServiceCallResult<SubmitFeedbackResponse>> {
    return this.execute((c) => c.submitFeedback(incidentId, payload), { isMutation: true });
  }

  getIncidentMemories(
    incidentId: string,
    refresh?: boolean,
  ): Promise<ServiceCallResult<IncidentMemoriesResponse>> {
    return this.execute((c) => c.getIncidentMemories(incidentId, refresh));
  }

  compareDemo(payload: DemoCompareRequest): Promise<ServiceCallResult<DemoCompareResponse>> {
    return this.execute((c) => c.compareDemo(payload));
  }

  getMetrics(organizationId?: string): Promise<ServiceCallResult<OperationalMetricsResponse>> {
    return this.execute((c) => c.getMetrics(organizationId));
  }

  listOrganizationMembers(
    organizationId: string,
  ): Promise<ServiceCallResult<OrganizationMembersResponse>> {
    return this.execute((c) => c.listOrganizationMembers(organizationId));
  }

  createInvitation(
    organizationId: string,
    payload: CreateInvitationRequest,
  ): Promise<ServiceCallResult<CreateInvitationResponse>> {
    return this.execute((c) => c.createInvitation(organizationId, payload), { isMutation: true });
  }

  listInvitations(
    organizationId: string,
  ): Promise<ServiceCallResult<OrganizationInvitationsResponse>> {
    return this.execute((c) => c.listInvitations(organizationId));
  }

  revokeInvitation(
    organizationId: string,
    invitationId: string,
  ): Promise<ServiceCallResult<OrganizationInvitationItem>> {
    return this.execute((c) => c.revokeInvitation(organizationId, invitationId), {
      isMutation: true,
    });
  }

  acceptInvitation(token: string): Promise<ServiceCallResult<AcceptInvitationResponse>> {
    return this.execute((c) => c.acceptInvitation(token), { isMutation: true });
  }

  updateMemberRole(
    organizationId: string,
    memberUserId: string,
    payload: UpdateMemberRoleRequest,
  ): Promise<ServiceCallResult<UpdateMemberRoleResponse>> {
    return this.execute((c) => c.updateMemberRole(organizationId, memberUserId, payload), {
      isMutation: true,
    });
  }

  removeMember(
    organizationId: string,
    memberUserId: string,
  ): Promise<ServiceCallResult<RemoveMemberResponse>> {
    return this.execute((c) => c.removeMember(organizationId, memberUserId), { isMutation: true });
  }

  createPersonalWorkspace(
    name?: string,
  ): Promise<ServiceCallResult<OrganizationMembershipItem>> {
    return this.execute((c) => c.createPersonalWorkspace(name), { isMutation: true });
  }

  getOrganizationMemoryStatus(
    organizationId: string,
  ): Promise<ServiceCallResult<OrganizationMemoryStatusResponse>> {
    return this.execute((c) => c.getOrganizationMemoryStatus(organizationId));
  }
}
