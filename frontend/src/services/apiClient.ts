import type { AxiosInstance } from "axios";
import { assertJsonObject, createSentinelHttpClient, SentinelApiError } from "@/services/httpClient";
import type {
  AcceptInvitationResponse,
  AnalyzeIncidentRequest,
  AuthContextResponse,
  CreateIncidentRequest,
  CreateInvitationRequest,
  CreateInvitationResponse,
  DemoCompareRequest,
  DemoCompareResponse,
  HealthResponse,
  Incident,
  IncidentAnalysisResponse,
  IncidentDetailResponse,
  IncidentListResponse,
  IncidentMemoriesResponse,
  IncidentStatus,
  MessageProcessRequest,
  MessageProcessResponse,
  OperationalMetricsResponse,
  OrganizationInvitationItem,
  OrganizationInvitationsResponse,
  OrganizationMembershipItem,
  OrganizationMemoryStatusResponse,
  OrganizationMembersResponse,
  RemoveMemberResponse,
  Severity,
  SubmitFeedbackRequest,
  SubmitFeedbackResponse,
  UpdateMemberRoleRequest,
  UpdateMemberRoleResponse,
} from "@/types/api";

export { SentinelApiError };

export interface ListIncidentsParams {
  organization_id?: string;
  service_name?: string;
  status?: IncidentStatus;
  severity?: Severity;
  limit?: number;
  offset?: number;
}

export interface CreateIncidentOptions {
  idempotencyKey?: string;
}

export interface SentinelApiClient {
  getHealth(): Promise<HealthResponse>;
  getAuthContext(): Promise<AuthContextResponse>;
  listIncidents(params?: ListIncidentsParams): Promise<IncidentListResponse>;
  getIncidentDetail(incidentId: string): Promise<IncidentDetailResponse>;
  createIncident(
    payload: CreateIncidentRequest,
    options?: CreateIncidentOptions,
  ): Promise<Incident>;
  analyzeIncident(
    incidentId: string,
    payload: AnalyzeIncidentRequest,
  ): Promise<IncidentAnalysisResponse>;
  processMessage(
    payload: MessageProcessRequest,
    options?: CreateIncidentOptions,
  ): Promise<MessageProcessResponse>;
  submitFeedback(
    incidentId: string,
    payload: SubmitFeedbackRequest,
  ): Promise<SubmitFeedbackResponse>;
  getIncidentMemories(incidentId: string, refresh?: boolean): Promise<IncidentMemoriesResponse>;
  compareDemo(payload: DemoCompareRequest): Promise<DemoCompareResponse>;
  getMetrics(organizationId?: string): Promise<OperationalMetricsResponse>;
  listOrganizationMembers(organizationId: string): Promise<OrganizationMembersResponse>;
  createInvitation(
    organizationId: string,
    payload: CreateInvitationRequest,
  ): Promise<CreateInvitationResponse>;
  listInvitations(organizationId: string): Promise<OrganizationInvitationsResponse>;
  revokeInvitation(
    organizationId: string,
    invitationId: string,
  ): Promise<OrganizationInvitationItem>;
  acceptInvitation(token: string): Promise<AcceptInvitationResponse>;
  updateMemberRole(
    organizationId: string,
    memberUserId: string,
    payload: UpdateMemberRoleRequest,
  ): Promise<UpdateMemberRoleResponse>;
  removeMember(organizationId: string, memberUserId: string): Promise<RemoveMemberResponse>;
  createPersonalWorkspace(name?: string): Promise<OrganizationMembershipItem>;
  getOrganizationMemoryStatus(organizationId: string): Promise<OrganizationMemoryStatusResponse>;
}

function assertContract(condition: boolean, endpoint: string): void {
  if (!condition) {
    throw new SentinelApiError(
      `Unexpected payload shape from ${endpoint} (endpoint does not match SENTINEL API contract).`,
      502,
      "INCOMPATIBLE_BACKEND",
    );
  }
}

export class HttpSentinelApiClient implements SentinelApiClient {
  private readonly http: AxiosInstance;

  constructor(baseUrl: string, getAccessToken: () => string | null) {
    const rawTimeout = Number(import.meta.env.VITE_API_TIMEOUT_MS ?? "45000");
    const timeoutMs = Number.isFinite(rawTimeout) && rawTimeout > 0 ? rawTimeout : 45000;
    this.http = createSentinelHttpClient(baseUrl, getAccessToken, timeoutMs);
  }

  async getHealth(): Promise<HealthResponse> {
    const { data } = await this.http.get<HealthResponse>("/health");
    const obj = assertJsonObject(data, "/health");
    const checks = obj.checks as Record<string, unknown> | undefined;
    assertContract(
      typeof obj.service === "string" &&
        obj.service.toLowerCase().includes("sentinel") &&
        Boolean(checks && typeof checks.memory_module_importable === "boolean"),
      "GET /health",
    );
    return data;
  }

  async listIncidents(params: ListIncidentsParams = {}): Promise<IncidentListResponse> {
    const { data } = await this.http.get<IncidentListResponse>("/api/v1/incidents", { params });
    const obj = assertJsonObject(data, "/api/v1/incidents");
    assertContract(Array.isArray(obj.items), "GET /api/v1/incidents");
    return data;
  }

  async getIncidentDetail(incidentId: string): Promise<IncidentDetailResponse> {
    const { data } = await this.http.get<IncidentDetailResponse>(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}`,
    );
    const obj = assertJsonObject(data, "/api/v1/incidents/{id}");
    assertContract(typeof obj.incident_id === "string", "GET /api/v1/incidents/{id}");
    return data;
  }

  async createIncident(
    payload: CreateIncidentRequest,
    options: CreateIncidentOptions = {},
  ): Promise<Incident> {
    const config = options.idempotencyKey
      ? { headers: { "Idempotency-Key": options.idempotencyKey } }
      : undefined;
    const { data } = await this.http.post<Incident>("/api/v1/incidents", payload, config);
    const obj = assertJsonObject(data, "POST /api/v1/incidents");
    assertContract(typeof obj.incident_id === "string", "POST /api/v1/incidents");
    return data;
  }

  async analyzeIncident(
    incidentId: string,
    payload: AnalyzeIncidentRequest,
  ): Promise<IncidentAnalysisResponse> {
    const { data } = await this.http.post<IncidentAnalysisResponse>(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}/analyze`,
      payload,
    );
    const obj = assertJsonObject(data, "POST /api/v1/incidents/{id}/analyze");
    assertContract(
      typeof obj.incident_id === "string" && Array.isArray(obj.root_cause_hypotheses),
      "POST /api/v1/incidents/{id}/analyze",
    );
    return data;
  }

  async submitFeedback(
    incidentId: string,
    payload: SubmitFeedbackRequest,
  ): Promise<SubmitFeedbackResponse> {
    const { data } = await this.http.post<SubmitFeedbackResponse>(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}/feedback`,
      payload,
    );
    const obj = assertJsonObject(data, "POST /api/v1/incidents/{id}/feedback");
    assertContract(typeof obj.feedback_id === "string", "POST /api/v1/incidents/{id}/feedback");
    return data;
  }

  async getIncidentMemories(
    incidentId: string,
    refresh = false,
  ): Promise<IncidentMemoriesResponse> {
    const { data } = await this.http.get<IncidentMemoriesResponse>(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}/memories`,
      { params: refresh ? { refresh: true } : undefined },
    );
    const obj = assertJsonObject(data, "GET /api/v1/incidents/{id}/memories");
    assertContract(
      typeof obj.incident_id === "string" && Array.isArray(obj.items),
      "GET /api/v1/incidents/{id}/memories",
    );
    return data;
  }

  async compareDemo(payload: DemoCompareRequest): Promise<DemoCompareResponse> {
    const { data } = await this.http.post<DemoCompareResponse>("/api/v1/demo/compare", payload);
    const obj = assertJsonObject(data, "POST /api/v1/demo/compare");
    assertContract(
      typeof obj.incident_id === "string" && Boolean(obj.without_memory && obj.with_memory),
      "POST /api/v1/demo/compare",
    );
    return data;
  }

  async getAuthContext(): Promise<AuthContextResponse> {
    const { data } = await this.http.get<AuthContextResponse>("/api/v1/me");
    const obj = assertJsonObject(data, "/api/v1/me");
    assertContract(
      typeof obj.user_id === "string" &&
        (obj.membership_status === "resolved" || obj.membership_status === "missing_membership") &&
        Array.isArray(obj.organizations),
      "GET /api/v1/me",
    );
    return data;
  }

  async processMessage(
    payload: MessageProcessRequest,
    options: CreateIncidentOptions = {},
  ): Promise<MessageProcessResponse> {
    const config = options.idempotencyKey
      ? { headers: { "Idempotency-Key": options.idempotencyKey } }
      : undefined;
    const { data } = await this.http.post<MessageProcessResponse>(
      "/api/v1/messages/process",
      payload,
      config,
    );
    const obj = assertJsonObject(data, "POST /api/v1/messages/process");
    assertContract(
      typeof obj.message_id === "string" &&
        typeof obj.intent === "string" &&
        typeof obj.reply === "string" &&
        Array.isArray(obj.processing_steps),
      "POST /api/v1/messages/process",
    );
    return data;
  }

  async getMetrics(organizationId?: string): Promise<OperationalMetricsResponse> {
    const { data } = await this.http.get<OperationalMetricsResponse>("/api/v1/metrics", {
      params: organizationId ? { organization_id: organizationId } : undefined,
    });
    const obj = assertJsonObject(data, "GET /api/v1/metrics");
    assertContract(
      typeof obj.total_incidents === "number" && Boolean(obj.severity_breakdown),
      "GET /api/v1/metrics",
    );
    return data;
  }

  async listOrganizationMembers(organizationId: string): Promise<OrganizationMembersResponse> {
    const { data } = await this.http.get<OrganizationMembersResponse>(
      `/api/v1/organizations/${encodeURIComponent(organizationId)}/members`,
    );
    const obj = assertJsonObject(data, "/api/v1/organizations/{id}/members");
    assertContract(
      typeof obj.organization_id === "string" && Array.isArray(obj.items),
      "GET /api/v1/organizations/{id}/members",
    );
    return data;
  }

  async createInvitation(
    organizationId: string,
    payload: CreateInvitationRequest,
  ): Promise<CreateInvitationResponse> {
    const { data } = await this.http.post<CreateInvitationResponse>(
      `/api/v1/organizations/${encodeURIComponent(organizationId)}/invitations`,
      payload,
    );
    const obj = assertJsonObject(data, "/api/v1/organizations/{id}/invitations");
    assertContract(
      Boolean(obj.invitation) &&
        typeof obj.invite_token === "string" &&
        typeof obj.invite_path === "string",
      "POST /api/v1/organizations/{id}/invitations",
    );
    return data;
  }

  async listInvitations(organizationId: string): Promise<OrganizationInvitationsResponse> {
    const { data } = await this.http.get<OrganizationInvitationsResponse>(
      `/api/v1/organizations/${encodeURIComponent(organizationId)}/invitations`,
    );
    const obj = assertJsonObject(data, "/api/v1/organizations/{id}/invitations");
    assertContract(
      typeof obj.organization_id === "string" && Array.isArray(obj.items),
      "GET /api/v1/organizations/{id}/invitations",
    );
    return data;
  }

  async revokeInvitation(
    organizationId: string,
    invitationId: string,
  ): Promise<OrganizationInvitationItem> {
    const { data } = await this.http.delete<OrganizationInvitationItem>(
      `/api/v1/organizations/${encodeURIComponent(organizationId)}/invitations/${encodeURIComponent(invitationId)}`,
    );
    const obj = assertJsonObject(data, "DELETE /api/v1/organizations/{id}/invitations/{inviteId}");
    assertContract(
      typeof obj.invitation_id === "string" && obj.status === "revoked",
      "DELETE /api/v1/organizations/{id}/invitations/{inviteId}",
    );
    return data;
  }

  async acceptInvitation(token: string): Promise<AcceptInvitationResponse> {
    const { data } = await this.http.post<AcceptInvitationResponse>(
      "/api/v1/invitations/accept",
      { token },
    );
    const obj = assertJsonObject(data, "POST /api/v1/invitations/accept");
    assertContract(
      typeof obj.invitation_id === "string" &&
        typeof obj.organization_id === "string" &&
        obj.status === "accepted",
      "POST /api/v1/invitations/accept",
    );
    return data;
  }

  async updateMemberRole(
    organizationId: string,
    memberUserId: string,
    payload: UpdateMemberRoleRequest,
  ): Promise<UpdateMemberRoleResponse> {
    const { data } = await this.http.patch<UpdateMemberRoleResponse>(
      `/api/v1/organizations/${encodeURIComponent(organizationId)}/members/${encodeURIComponent(memberUserId)}/role`,
      payload,
    );
    const obj = assertJsonObject(data, "PATCH /api/v1/organizations/{id}/members/{uid}/role");
    assertContract(
      typeof obj.organization_id === "string" &&
        typeof obj.user_id === "string" &&
        (obj.role === "admin" || obj.role === "member"),
      "PATCH /api/v1/organizations/{id}/members/{uid}/role",
    );
    return data;
  }

  async removeMember(
    organizationId: string,
    memberUserId: string,
  ): Promise<RemoveMemberResponse> {
    const { data } = await this.http.delete<RemoveMemberResponse>(
      `/api/v1/organizations/${encodeURIComponent(organizationId)}/members/${encodeURIComponent(memberUserId)}`,
    );
    const obj = assertJsonObject(data, "DELETE /api/v1/organizations/{id}/members/{uid}");
    assertContract(
      typeof obj.organization_id === "string" &&
        typeof obj.user_id === "string" &&
        obj.removed === true,
      "DELETE /api/v1/organizations/{id}/members/{uid}",
    );
    return data;
  }

  async createPersonalWorkspace(name?: string): Promise<OrganizationMembershipItem> {
    const body = name?.trim() ? { name: name.trim() } : {};
    const { data } = await this.http.post<OrganizationMembershipItem>(
      "/api/v1/organizations/personal",
      body,
    );
    const obj = assertJsonObject(data, "POST /api/v1/organizations/personal");
    assertContract(
      typeof obj.organization_id === "string" && typeof obj.hindsight_bank_id === "string",
      "POST /api/v1/organizations/personal",
    );
    return data;
  }

  async getOrganizationMemoryStatus(
    organizationId: string,
  ): Promise<OrganizationMemoryStatusResponse> {
    const { data } = await this.http.get<OrganizationMemoryStatusResponse>(
      `/api/v1/organizations/${encodeURIComponent(organizationId)}/memory-status`,
    );
    const obj = assertJsonObject(data, "/api/v1/organizations/{id}/memory-status");
    assertContract(
      typeof obj.bank_id === "string" &&
        typeof obj.provider_key_configured === "boolean" &&
        (obj.bank_exists === null || typeof obj.bank_exists === "boolean") &&
        typeof obj.checked_at === "string",
      "GET /api/v1/organizations/{id}/memory-status",
    );
    return data;
  }
}
