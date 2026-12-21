/**
 * Shared TypeScript API contracts aligned strictly with docs/API_CONTRACT.md (v1).
 */

export type Severity = "critical" | "high" | "medium" | "low";
export type IncidentStatus = "open" | "investigating" | "resolved";
export type EnvironmentName = "production" | "staging" | "development";
export type AnalysisStatus = "completed" | "degraded_no_memory" | "failed";
export type FeedbackOutcome = "resolved" | "partially_resolved" | "unresolved";
export type ActionRiskLevel = "safe_read_only" | "requires_engineer_approval";
export type ActionSource = "hindsight_verified_history" | "groq_reasoning" | string;

export interface ApiErrorEnvelope {
  error: {
    code: string;
    message: string;
    details?: Record<string, unknown>;
    request_id?: string;
  };
}

export interface HealthChecks {
  memory_module_importable: boolean;
  groq_configured: boolean;
  hindsight_configured: boolean;
  supabase_configured: boolean;
}

export interface HealthResponse {
  status: string;
  service: string;
  version: string;
  environment: string;
  timestamp: string;
  checks: HealthChecks;
}

export interface CreateIncidentRequest {
  organization_id: string;
  title: string;
  service_name: string;
  environment: EnvironmentName;
  description: string;
  error_logs: string;
  reported_severity?: Severity;
  metadata?: Record<string, unknown>;
}

export interface Incident {
  incident_id: string;
  organization_id: string;
  created_by: string | null;
  title: string;
  service_name: string;
  environment: EnvironmentName;
  description: string;
  error_logs: string;
  reported_severity: Severity | null;
  classified_severity?: Severity | null;
  status: IncidentStatus;
  metadata: Record<string, unknown>;
  created_at: string;
  updated_at: string;
}

export interface IncidentSummaryItem {
  incident_id: string;
  title: string;
  service_name: string;
  environment: EnvironmentName;
  severity: Severity;
  status: IncidentStatus;
  created_at: string;
  updated_at: string;
}

export interface IncidentListResponse {
  items: IncidentSummaryItem[];
  total: number;
  limit: number;
  offset: number;
}

export interface RootCauseHypothesis {
  hypothesis: string;
  confidence: number;
  is_verified: boolean;
  rationale: string;
}

export interface RecommendedAction {
  step: number;
  action: string;
  risk_level: ActionRiskLevel;
  source: ActionSource;
}

export interface RecalledMemory {
  memory_id: string;
  incident_ref: string | null;
  service_name: string | null;
  summary: string;
  outcome: string | null;
  relevance_score: number | null;
  verified: boolean;
  recorded_at: string | null;
  failed_fixes?: string[];
  successful_fix?: string;
  confirmed_root_cause?: string;
}

export interface EvidenceReference {
  type: "hindsight_recall" | "hindsight_reflect" | string;
  reference_id: string;
  excerpt: string;
  timestamp: string;
}

export interface AnalyzeIncidentRequest {
  memory_enabled: boolean;
  include_reflect: boolean;
  max_recalled_memories?: number;
}

export interface IncidentAnalysisResponse {
  analysis_id?: string;
  incident_id: string;
  severity: Severity;
  summary: string;
  root_cause_hypotheses: RootCauseHypothesis[];
  recommended_actions: RecommendedAction[];
  recalled_memories: RecalledMemory[];
  evidence_references: EvidenceReference[];
  memory_enabled: boolean;
  analysis_status: AnalysisStatus;
  warnings: string[];
  model_used?: string | null;
  created_at?: string;
}

export interface SubmitFeedbackRequest {
  analysis_id?: string;
  outcome: FeedbackOutcome;
  confirmed_root_cause?: string;
  successful_fix?: string;
  failed_fixes: string[];
  recommendation_helpful: boolean | null;
  engineer_notes?: string;
  retain_in_memory: boolean;
}

export interface SubmitFeedbackResponse {
  feedback_id: string;
  incident_id: string;
  outcome: FeedbackOutcome;
  memory_retained: boolean;
  memory_reference_id: string | null;
  warnings: string[];
  created_at: string;
}

export interface FeedbackRecord {
  feedback_id: string;
  analysis_id?: string | null;
  incident_id?: string;
  outcome: FeedbackOutcome;
  confirmed_root_cause?: string | null;
  successful_fix?: string | null;
  failed_fixes: string[];
  recommendation_helpful: boolean | null;
  engineer_notes?: string | null;
  retained_in_memory: boolean;
  /** Compatibility alias emitted by the local mock adapter. */
  memory_retained?: boolean;
  memory_reference_id?: string | null;
  retain_in_memory?: boolean;
  created_at: string;
}

export interface IncidentDetailResponse extends Incident {
  latest_analysis: IncidentAnalysisResponse | null;
  feedback_history: FeedbackRecord[];
}

export interface MemoryReferenceItem {
  memory_reference_id: string;
  operation: "retain" | "recall" | "reflect";
  hindsight_document_id: string | null;
  verified: boolean;
  summary: string | null;
  created_at: string;
  incident_id?: string;
  service_name?: string;
  confirmed_root_cause?: string;
  successful_fix?: string;
  failed_fixes?: string[];
}

export interface IncidentMemoriesResponse {
  incident_id: string;
  bank_id: string;
  items: MemoryReferenceItem[];
  live_recall?: RecalledMemory[] | null;
  live_reflect?: string | null;
  live_recall_status?: string | null;
  live_reflect_status?: string | null;
  warnings?: string[];
}

export interface DemoCompareRequest {
  incident_id: string;
  include_reflect: boolean;
}

export interface DemoCompareResponse {
  incident_id: string;
  without_memory: IncidentAnalysisResponse;
  with_memory: IncidentAnalysisResponse;
  observable_differences: {
    recalled_memory_count: number;
    evidence_reference_count: number;
    had_reflection_insight: boolean;
  };
  generated_at: string;
  linked_feedback?: FeedbackRecord[];
}

export interface OperationalMetricsResponse {
  organization_id: string;
  total_incidents: number;
  resolved_incidents: number;
  verified_memories_retained: number;
  severity_breakdown: Record<Severity, number>;
  helpful_feedback_count: number;
  total_feedback_count: number;
  generated_at: string;
}

export type AdapterMode = "auto" | "live" | "mock";
export type DataSourceOrigin = "live_backend" | "mock_adapter";

export type OrgRole = "owner" | "admin" | "member";
export type OrgContextStatus = "idle" | "loading" | "resolved" | "missing_membership" | "lookup_error";

export interface OrganizationMembershipItem {
  organization_id: string;
  name: string | null;
  role: OrgRole;
  is_demo: boolean;
  hindsight_bank_id: string;
}

export interface AuthContextResponse {
  user_id: string;
  email: string | null;
  membership_status: "resolved" | "missing_membership";
  active_organization_id: string | null;
  active_organization_name: string | null;
  role: OrgRole | null;
  hindsight_bank_id: string | null;
  organizations: OrganizationMembershipItem[];
  message: string | null;
}

export type MessageIntent =
  | "security_incident"
  | "operational_incident"
  | "suspicious_activity"
  | "system_failure"
  | "threat_report"
  | "general_conversation"
  | "follow_up_message"
  | "incident_update";

export interface ConversationTurn {
  role: "user" | "assistant";
  content: string;
}

export interface MessageProcessRequest {
  message: string;
  organization_id?: string;
  incident_id?: string;
  service_name?: string;
  environment?: EnvironmentName;
  error_logs?: string;
  memory_enabled?: boolean;
  include_reflect?: boolean;
  conversation_history?: ConversationTurn[];
}

export interface ProcessingStep {
  step: string;
  status: "completed" | "skipped" | "degraded" | "failed";
  detail: string;
}

export interface ProviderStatusSnapshot {
  groq_configured: boolean;
  hindsight_configured: boolean;
  supabase_configured: boolean;
}

export interface MessageProcessResponse {
  message_id: string;
  intent: MessageIntent;
  confidence: number;
  classification_method: string;
  matched_signals: string[];
  organization_id: string;
  hindsight_bank_id: string;
  processing_steps: ProcessingStep[];
  reply: string;
  incident_created: boolean;
  incident_id: string | null;
  incident: Incident | null;
  analysis: IncidentAnalysisResponse | null;
  replayed: boolean;
  groq_called: boolean;
  hindsight_recalled: boolean;
  memory_retained: boolean;
  warnings: string[];
  provider_status: ProviderStatusSnapshot;
  created_at: string;
}

export type RealtimeConnectionState =
  | "idle"
  | "connecting"
  | "connected"
  | "reconnecting"
  | "fallback_polling"
  | "disconnected";

export type IncidentRealtimeEventType =
  | "incident.created"
  | "incident.updated"
  | "analysis.completed";

export interface IncidentRealtimePayload {
  incident_id: string;
  title?: string;
  service_name?: string;
  environment?: EnvironmentName;
  severity?: Severity;
  status?: IncidentStatus;
  analysis_id?: string;
  analysis_status?: AnalysisStatus;
  memory_enabled?: boolean;
  model_used?: string | null;
  recalled_memory_count?: number;
  created_at: string;
  updated_at?: string;
}

export interface IncidentRealtimeEvent {
  type: IncidentRealtimeEventType;
  event_id: string;
  organization_id: string;
  incident_id: string;
  timestamp: string;
  payload: IncidentRealtimePayload;
}

export type InviteableRole = "admin" | "member";
export type InvitationStatus = "pending" | "accepted" | "revoked" | "expired";

export interface OrganizationInvitationItem {
  invitation_id: string;
  organization_id: string;
  email: string;
  role: InviteableRole;
  status: InvitationStatus;
  invited_by: string | null;
  accepted_by: string | null;
  accepted_at: string | null;
  revoked_by: string | null;
  revoked_at: string | null;
  expires_at: string;
  created_at: string;
}

export interface CreateInvitationRequest {
  email: string;
  role: InviteableRole;
  expires_in_hours?: number;
}

export interface CreateInvitationResponse {
  invitation: OrganizationInvitationItem;
  invite_token: string;
  invite_path: string;
  email_delivery_configured: boolean;
  notice: string;
}

export interface OrganizationInvitationsResponse {
  organization_id: string;
  items: OrganizationInvitationItem[];
  total: number;
}

export interface AcceptInvitationResponse {
  invitation_id: string;
  organization_id: string;
  organization_name: string | null;
  role: OrgRole;
  status: "accepted";
  replayed: boolean;
  already_member: boolean;
  hindsight_bank_id: string;
}

export interface OrganizationMemberItem {
  user_id: string;
  full_name: string | null;
  email: string | null;
  avatar_url: string | null;
  role: OrgRole;
  joined_at: string;
}

export interface OrganizationMembersResponse {
  organization_id: string;
  organization_name: string | null;
  hindsight_bank_id: string;
  items: OrganizationMemberItem[];
  total: number;
}

export interface UpdateMemberRoleRequest {
  role: InviteableRole;
}

export interface UpdateMemberRoleResponse {
  organization_id: string;
  user_id: string;
  role: InviteableRole;
  joined_at: string;
}

export interface RemoveMemberResponse {
  organization_id: string;
  user_id: string;
  removed_role: OrgRole;
  removed: boolean;
}

export interface OrganizationMemoryStatusResponse {
  bank_id: string;
  provider_key_configured: boolean;
  bank_exists: boolean | null;
  checked_at: string;
}

export type OrganizationMemoryStatusFetchResult =
  | { kind: "ok"; data: OrganizationMemoryStatusResponse }
  | { kind: "forbidden" }
  | { kind: "unauthorized" }
  | { kind: "error" };
