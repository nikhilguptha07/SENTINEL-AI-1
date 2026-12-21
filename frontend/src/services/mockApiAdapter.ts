import type { CreateIncidentOptions, ListIncidentsParams, SentinelApiClient } from "@/services/apiClient";
import { SentinelApiError } from "@/services/apiClient";
import type {
  AcceptInvitationResponse,
  AnalyzeIncidentRequest,
  AuthContextResponse,
  CreateIncidentRequest,
  CreateInvitationRequest,
  CreateInvitationResponse,
  DemoCompareRequest,
  DemoCompareResponse,
  EvidenceReference,
  FeedbackRecord,
  HealthResponse,
  Incident,
  IncidentAnalysisResponse,
  IncidentDetailResponse,
  IncidentListResponse,
  IncidentMemoriesResponse,
  MemoryReferenceItem,
  MessageIntent,
  MessageProcessRequest,
  MessageProcessResponse,
  OperationalMetricsResponse,
  OrganizationInvitationItem,
  OrganizationInvitationsResponse,
  OrganizationMemberItem,
  OrganizationMembershipItem,
  OrganizationMemoryStatusResponse,
  OrganizationMembersResponse,
  RecalledMemory,
  RemoveMemberResponse,
  Severity,
  SubmitFeedbackRequest,
  SubmitFeedbackResponse,
  UpdateMemberRoleRequest,
  UpdateMemberRoleResponse,
} from "@/types/api";

const DEMO_ORG_ID = "550e8400-e29b-41d4-a716-446655440000";
const DEMO_USER_ID = "11111111-2222-3333-4444-555555555555";

export const INCIDENT_A_ID = "7f001122-aaaa-4bbb-8ccc-1234567890ab";
export const INCIDENT_B_ID = "8a1c6f42-3b7e-4b64-9a41-61f49a7f1101";

interface RetainedMemoryEntry {
  memory_id: string;
  incident_id: string;
  service_name: string;
  summary: string;
  outcome: string;
  confirmed_root_cause: string;
  successful_fix: string;
  failed_fixes: string[];
  verified: boolean;
  recorded_at: string;
  keywords: string[];
}

function canonicalFingerprint(value: unknown): string {
  if (Array.isArray(value)) {
    return `[${value.map(canonicalFingerprint).join(",")}]`;
  }
  if (value && typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>)
      .filter(([, v]) => v !== undefined)
      .sort(([a], [b]) => a.localeCompare(b));
    return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalFingerprint(v)}`).join(",")}}`;
  }
  return JSON.stringify(value);
}

function makeUuidLike(prefix: string, seq: number): string {
  const hex = seq.toString(16).padStart(4, "0");
  return `${prefix}-${hex}-4b64-9a41-61f49a7f${hex}`;
}

export class MockSentinelApiClient implements SentinelApiClient {
  private incidents: Incident[] = [];
  private analyses: Map<string, IncidentAnalysisResponse[]> = new Map();
  private feedbackByIncident: Map<string, FeedbackRecord[]> = new Map();
  private memoryReferencesByIncident: Map<string, MemoryReferenceItem[]> = new Map();
  private readonly idempotencyKeys = new Map<string, { fingerprint: string; incident: Incident }>();
  private retainedMemories: RetainedMemoryEntry[] = [];
  private teamMembers: OrganizationMemberItem[] = [];
  private invitations: OrganizationInvitationItem[] = [];
  private sequence = 100;

  constructor() {
    this.seedDemoState();
  }

  reset(): void {
    this.incidents = [];
    this.analyses.clear();
    this.feedbackByIncident.clear();
    this.memoryReferencesByIncident.clear();
    this.retainedMemories = [];
    this.teamMembers = [];
    this.invitations = [];
    this.idempotencyKeys.clear();
    this.sequence = 100;
    this.seedDemoState();
  }

  private seedDemoState(): void {
    this.teamMembers = [
      {
        user_id: DEMO_USER_ID,
        full_name: "Demo Owner",
        email: "owner.demo@sentinel-ai.local",
        avatar_url: null,
        role: "owner",
        joined_at: "2026-12-01T00:00:00Z",
      },
    ];
    const incidentA: Incident = {
      incident_id: INCIDENT_A_ID,
      organization_id: DEMO_ORG_ID,
      created_by: DEMO_USER_ID,
      title: "Payment service returning HTTP 503 during peak checkout",
      service_name: "payment-service",
      environment: "production",
      description:
        "Checkout API calls started failing with 503 Service Unavailable 15 minutes after promotional traffic surge.",
      error_logs:
        "2026-12-10T10:14:22Z ERROR [checkout-worker-4] HikariPool-1 - Connection is not available, request timed out after 30000ms.\n2026-12-10T10:14:23Z WARN  [http-nio-8080] POST /api/payments/charge -> 503 Service Unavailable (active=10, idle=0, waiting=47)",
      reported_severity: "critical",
      classified_severity: "critical",
      status: "resolved",
      metadata: {
        region: "ap-south-1",
        version: "v2.12.0",
        endpoint: "/api/payments/charge",
      },
      created_at: "2026-12-10T10:15:00Z",
      updated_at: "2026-12-10T11:15:00Z",
    };

    const incidentB: Incident = {
      incident_id: INCIDENT_B_ID,
      organization_id: DEMO_ORG_ID,
      created_by: DEMO_USER_ID,
      title: "Checkout requests timing out with HTTP 503 after v2.14.3 deploy",
      service_name: "payment-service",
      environment: "production",
      description:
        "Post-deployment traffic sees intermittent HTTP 503 responses on payment capture with rising DB wait queue.",
      error_logs:
        "2026-12-16T05:21:10Z ERROR [payment-api-2] HikariPool-1 - Connection is not available, request timed out after 30000ms.\n2026-12-16T05:21:11Z ERROR [payment-api-2] Upstream checkout handler aborted with HTTP 503 (waiting_threads=38)",
      reported_severity: "high",
      classified_severity: "critical",
      status: "open",
      metadata: {
        region: "ap-south-1",
        version: "v2.14.3",
        endpoint: "/api/payments/capture",
      },
      created_at: "2026-12-16T05:22:00Z",
      updated_at: "2026-12-16T05:22:00Z",
    };

    const incidentAuth: Incident = {
      incident_id: "3f8a1290-9c44-41d1-a220-883322110044",
      organization_id: DEMO_ORG_ID,
      created_by: DEMO_USER_ID,
      title: "JWT token verification latency spikes in auth-gateway",
      service_name: "auth-gateway",
      environment: "production",
      description: "JWKS cache miss storm after key rotation caused 1.8s p99 auth latency.",
      error_logs:
        "2026-12-14T08:40:11Z WARN [jwks-fetcher] Remote JWKS endpoint rate-limited (HTTP 429); retrying in 2000ms",
      reported_severity: "medium",
      classified_severity: "medium",
      status: "resolved",
      metadata: { region: "ap-south-1", version: "v1.9.4", endpoint: "/oauth/verify" },
      created_at: "2026-12-14T08:41:00Z",
      updated_at: "2026-12-14T09:12:00Z",
    };

    const incidentRedis: Incident = {
      incident_id: "5d19b044-22af-4d88-9012-774411009988",
      organization_id: DEMO_ORG_ID,
      created_by: DEMO_USER_ID,
      title: "Session cache eviction surge on redis-cluster-prod",
      service_name: "redis-cache",
      environment: "staging",
      description: "TTL missing on webhook idempotency keys causing premature eviction of active sessions.",
      error_logs:
        "2026-12-15T14:10:03Z WARN [redis-monitor] evicted_keys/sec=412 exceeds threshold (maxmemory_policy=allkeys-lru)",
      reported_severity: "low",
      classified_severity: "medium",
      status: "investigating",
      metadata: { region: "ap-south-1", version: "v3.1.0", endpoint: "redis-cluster-02" },
      created_at: "2026-12-15T14:12:00Z",
      updated_at: "2026-12-15T14:30:00Z",
    };

    this.incidents = [incidentB, incidentRedis, incidentAuth, incidentA];

    const feedbackA: FeedbackRecord = {
      feedback_id: "99887766-5544-4333-8222-11110000aaaa",
      incident_id: INCIDENT_A_ID,
      analysis_id: "1a2b3c4d-0001-4c11-8e23-99a0b1c2d3e4",
      outcome: "resolved",
      confirmed_root_cause:
        "PostgreSQL connection pool exhaustion caused by an unclosed DB session in the payment retry fallback handler.",
      successful_fix:
        "Wrapped retry query in explicit context manager to release connections and raised Hikari maximumPoolSize from 10 to 25.",
      failed_fixes: [
        "Restarting payment-service pods temporarily cleared waiting threads for 4 minutes before pool exhaustion recurred.",
      ],
      recommendation_helpful: true,
      engineer_notes: "Verified under load test; zero 503 responses after deploying fix v2.12.1.",
      retain_in_memory: true,
      retained_in_memory: true,
      memory_retained: true,
      memory_reference_id: "mem_sim_101",
      created_at: "2026-12-10T11:15:00Z",
    };

    const feedbackAuth: FeedbackRecord = {
      feedback_id: "99887766-5544-4333-8222-11110000bbbb",
      incident_id: incidentAuth.incident_id,
      outcome: "resolved",
      confirmed_root_cause: "In-memory JWKS cache TTL expired simultaneously across all replicas.",
      successful_fix: "Added jittered background JWKS refresh and stale-while-revalidate fallback.",
      failed_fixes: ["Increasing replica count worsened upstream 429 rate-limits."],
      recommendation_helpful: true,
      engineer_notes: "Deployed v1.9.5; p99 dropped below 45ms.",
      retain_in_memory: true,
      retained_in_memory: true,
      memory_retained: true,
      memory_reference_id: "mem_sim_102",
      created_at: "2026-12-14T09:12:00Z",
    };

    this.feedbackByIncident.set(INCIDENT_A_ID, [feedbackA]);
    this.feedbackByIncident.set(incidentAuth.incident_id, [feedbackAuth]);

    this.retainedMemories = [
      {
        memory_id: "mem_sim_101",
        incident_id: INCIDENT_A_ID,
        service_name: "payment-service",
        summary:
          "Verified fix: wrapped retry query in explicit context manager to release DB connections and tuned Hikari maximumPoolSize 10 -> 25.",
        outcome: "resolved",
        confirmed_root_cause: feedbackA.confirmed_root_cause ?? "",
        successful_fix: feedbackA.successful_fix ?? "",
        failed_fixes: feedbackA.failed_fixes,
        verified: true,
        recorded_at: "2026-12-10T11:15:00Z",
        keywords: ["payment-service", "503", "hikaripool", "connection", "pool", "checkout", "postgres"],
      },
      {
        memory_id: "mem_sim_102",
        incident_id: incidentAuth.incident_id,
        service_name: "auth-gateway",
        summary:
          "Verified fix: jittered JWKS refresh & stale-while-revalidate prevented upstream HTTP 429 rate-limit cascades.",
        outcome: "resolved",
        confirmed_root_cause: feedbackAuth.confirmed_root_cause ?? "",
        successful_fix: feedbackAuth.successful_fix ?? "",
        failed_fixes: feedbackAuth.failed_fixes,
        verified: true,
        recorded_at: "2026-12-14T09:12:00Z",
        keywords: ["auth-gateway", "jwks", "429", "jwt", "latency"],
      },
    ];

    this.memoryReferencesByIncident.set(INCIDENT_A_ID, [
      {
        memory_reference_id: "44445555-6666-4777-8888-999900001111",
        operation: "retain",
        hindsight_document_id: "mem_sim_101",
        verified: true,
        summary: feedbackA.successful_fix ?? "",
        created_at: "2026-12-10T11:15:00Z",
        incident_id: INCIDENT_A_ID,
        service_name: "payment-service",
        confirmed_root_cause: feedbackA.confirmed_root_cause ?? undefined,
        successful_fix: feedbackA.successful_fix ?? undefined,
        failed_fixes: feedbackA.failed_fixes,
      },
    ]);

    this.memoryReferencesByIncident.set(incidentAuth.incident_id, [
      {
        memory_reference_id: "44445555-6666-4777-8888-999900002222",
        operation: "retain",
        hindsight_document_id: "mem_sim_102",
        verified: true,
        summary: feedbackAuth.successful_fix ?? "",
        created_at: "2026-12-14T09:12:00Z",
        incident_id: incidentAuth.incident_id,
        service_name: "auth-gateway",
        confirmed_root_cause: feedbackAuth.confirmed_root_cause ?? undefined,
        successful_fix: feedbackAuth.successful_fix ?? undefined,
        failed_fixes: feedbackAuth.failed_fixes,
      },
    ]);

    this.analyses.set(INCIDENT_A_ID, [
      {
        analysis_id: "1a2b3c4d-0001-4c11-8e23-99a0b1c2d3e4",
        incident_id: INCIDENT_A_ID,
        severity: "critical",
        summary:
          "Checkout handlers are failing with HTTP 503 after HikariPool-1 connection acquisition timeouts.",
        root_cause_hypotheses: [
          {
            hypothesis: "PostgreSQL connection pool exhaustion or slow query blocking checkout slots.",
            confidence: 0.72,
            is_verified: false,
            rationale: "Initial occurrence before historical memory was retained for payment-service.",
          },
        ],
        recommended_actions: [
          {
            step: 1,
            action: "Inspect active PostgreSQL connections and HikariPool active/waiting thread metrics.",
            risk_level: "safe_read_only",
            source: "groq_reasoning",
          },
          {
            step: 2,
            action: "Review recent code paths in v2.12.0 for unclosed transactions.",
            risk_level: "requires_engineer_approval",
            source: "groq_reasoning",
          },
        ],
        recalled_memories: [],
        evidence_references: [],
        memory_enabled: false,
        analysis_status: "completed",
        warnings: ["[MOCK ADAPTER] Simulated local data — initial Incident A baseline before retention."],
        model_used: "openai/gpt-oss-120b (mock-adapter)",
        created_at: "2026-12-10T10:18:00Z",
      },
    ]);
  }

  private matchMemories(incident: Incident, limit: number): RetainedMemoryEntry[] {
    const haystack = `${incident.service_name} ${incident.title} ${incident.description} ${incident.error_logs}`.toLowerCase();
    return this.retainedMemories
      .filter((entry) => {
        if (entry.incident_id === incident.incident_id) return false;
        if (entry.service_name.toLowerCase() === incident.service_name.toLowerCase()) return true;
        return entry.keywords.some((kw) => haystack.includes(kw));
      })
      .slice(0, limit);
  }

  private buildAnalysis(
    incident: Incident,
    memoryEnabled: boolean,
    includeReflect: boolean,
    maxRecalled = 5,
  ): IncidentAnalysisResponse {
    this.sequence += 1;
    const now = new Date().toISOString();

    if (!memoryEnabled) {
      return {
        analysis_id: makeUuidLike("2c9d1140", this.sequence),
        incident_id: incident.incident_id,
        severity: incident.reported_severity === "critical" ? "critical" : "high",
        summary: `Stateless triage for ${incident.service_name}: error logs indicate service degradation without historical incident context.`,
        root_cause_hypotheses: [
          {
            hypothesis:
              "Transient downstream resource contention, dependency latency, or overloaded worker pool.",
            confidence: 0.58,
            is_verified: false,
            rationale:
              "Derived solely from current incident logs with Hindsight memory disabled (no prior outcomes available).",
          },
          {
            hypothesis: "Recent deployment regression or configuration drift under load.",
            confidence: 0.44,
            is_verified: false,
            rationale: "Generic post-release triage hypothesis.",
          },
        ],
        recommended_actions: [
          {
            step: 1,
            action: `Check ${incident.service_name} container health and consider rolling pod restart to clear blocked threads.`,
            risk_level: "requires_engineer_approval",
            source: "groq_reasoning",
          },
          {
            step: 2,
            action: "Inspect database CPU, connection counts, and application logs around failure window.",
            risk_level: "safe_read_only",
            source: "groq_reasoning",
          },
        ],
        recalled_memories: [],
        evidence_references: [],
        memory_enabled: false,
        analysis_status: "completed",
        warnings: [
          "[MOCK ADAPTER] Simulated stateless response — Hindsight memory disabled (not called).",
        ],
        model_used: "openai/gpt-oss-120b (mock-adapter)",
        created_at: now,
      };
    }

    const matches = this.matchMemories(incident, maxRecalled);
    const recalled: RecalledMemory[] = matches.map((entry, idx) => ({
      memory_id: entry.memory_id,
      incident_ref: entry.incident_id,
      service_name: entry.service_name,
      summary: entry.summary,
      outcome: entry.outcome,
      relevance_score: Number(Math.max(0.76, 0.93 - idx * 0.06).toFixed(2)),
      verified: entry.verified,
      recorded_at: entry.recorded_at,
      confirmed_root_cause: entry.confirmed_root_cause,
      successful_fix: entry.successful_fix,
      failed_fixes: entry.failed_fixes,
    }));

    const evidence: EvidenceReference[] = recalled.map((mem) => ({
      type: "hindsight_recall",
      reference_id: mem.memory_id,
      excerpt: `${mem.summary}${mem.failed_fixes?.length ? ` | Failed fix warning: ${mem.failed_fixes[0]}` : ""}`,
      timestamp: mem.recorded_at ?? now,
    }));

    if (includeReflect && recalled.length > 0) {
      const top = recalled[0];
      evidence.push({
        type: "hindsight_reflect",
        reference_id: `reflect_sim_${this.sequence}`,
        excerpt: `Pattern synthesis for ${incident.service_name}: prioritize checking "${top.confirmed_root_cause || top.summary}"${top.failed_fixes?.length ? ` and avoid "${top.failed_fixes[0]}"` : ""}.`,
        timestamp: now,
      });
    }

    const topMatch = matches[0];
    const hasHistory = Boolean(topMatch);

    return {
      analysis_id: makeUuidLike("2c9d1140", this.sequence),
      incident_id: incident.incident_id,
      severity: hasHistory ? "critical" : (incident.reported_severity ?? "medium"),
      summary: hasHistory
        ? `Memory-informed diagnosis for ${incident.service_name}: symptoms strongly align with verified past incident ${topMatch.incident_id.slice(0, 8)} (${topMatch.confirmed_root_cause}).`
        : `No prior retained memories matched ${incident.service_name}; returning unverified baseline hypotheses.`,
      root_cause_hypotheses: hasHistory
        ? [
            {
              hypothesis: `${topMatch.confirmed_root_cause} (Unverified for current incident until confirmed)`,
              confidence: 0.89,
              is_verified: false,
              rationale: `Recalled verified memory ${topMatch.memory_id} from ${topMatch.service_name} with matching log signature.`,
            },
            {
              hypothesis: "Secondary pool sizing limit exceeded under post-deploy concurrency.",
              confidence: 0.62,
              is_verified: false,
              rationale: "Supporting hypothesis to check alongside connection-release audit.",
            },
          ]
        : [
            {
              hypothesis: "Resource exhaustion or upstream dependency timeout.",
              confidence: 0.55,
              is_verified: false,
              rationale: "No matching Hindsight memories existed in the mock bank yet.",
            },
          ],
      recommended_actions: hasHistory
        ? [
            {
              step: 1,
              action: `Verify active connection leaks and apply previously successful pattern: ${topMatch.successful_fix}`,
              risk_level: "requires_engineer_approval",
              source: "hindsight_verified_history",
            },
            {
              step: 2,
              action: topMatch.failed_fixes.length
                ? `Avoid unverified temporary restart — past incident noted failed fix: "${topMatch.failed_fixes[0]}"`
                : "Inspect active DB queries and connection pool saturation metrics (read-only).",
              risk_level: "safe_read_only",
              source: "hindsight_verified_history",
            },
          ]
        : [
            {
              step: 1,
              action: "Capture thread dump and inspect dependency latency metrics (read-only).",
              risk_level: "safe_read_only",
              source: "groq_reasoning",
            },
          ],
      recalled_memories: recalled,
      evidence_references: evidence,
      memory_enabled: true,
      analysis_status: "completed",
      warnings: [
        "[MOCK ADAPTER] Simulated memory retrieval from in-browser demo state — connect backend for live Hindsight Cloud.",
      ],
      model_used: "openai/gpt-oss-120b (mock-adapter)",
      created_at: now,
    };
  }

  async getHealth(): Promise<HealthResponse> {
    return {
      status: "ok",
      service: "sentinel-mock-adapter",
      version: "0.1.0",
      environment: "mock-browser-demo",
      timestamp: new Date().toISOString(),
      checks: {
        memory_module_importable: false,
        groq_configured: false,
        hindsight_configured: false,
        supabase_configured: false,
      },
    };
  }

  async listIncidents(params: ListIncidentsParams = {}): Promise<IncidentListResponse> {
    let filtered = [...this.incidents];
    if (params.service_name) {
      const needle = params.service_name.toLowerCase();
      filtered = filtered.filter((item) => item.service_name.toLowerCase().includes(needle));
    }
    if (params.status) {
      filtered = filtered.filter((item) => item.status === params.status);
    }
    if (params.severity) {
      filtered = filtered.filter(
        (item) => (item.classified_severity ?? item.reported_severity) === params.severity,
      );
    }
    const offset = params.offset ?? 0;
    const limit = params.limit ?? 20;
    const paged = filtered.slice(offset, offset + limit);

    return {
      items: paged.map((item) => ({
        incident_id: item.incident_id,
        title: item.title,
        service_name: item.service_name,
        environment: item.environment,
        severity: item.classified_severity ?? item.reported_severity ?? "medium",
        status: item.status,
        created_at: item.created_at,
        updated_at: item.updated_at,
      })),
      total: filtered.length,
      limit,
      offset,
    };
  }

  async getIncidentDetail(incidentId: string): Promise<IncidentDetailResponse> {
    const incident = this.incidents.find((item) => item.incident_id === incidentId);
    if (!incident) {
      throw new SentinelApiError(`Incident ${incidentId} not found`, 404, "NOT_FOUND");
    }
    const history = this.analyses.get(incidentId) ?? [];
    return {
      ...incident,
      latest_analysis: history[0] ?? null,
      feedback_history: this.feedbackByIncident.get(incidentId) ?? [],
    };
  }

  async createIncident(
    payload: CreateIncidentRequest,
    options: CreateIncidentOptions = {},
  ): Promise<Incident> {
    if (options.idempotencyKey) {
      const scopedKey = `${payload.organization_id || DEMO_ORG_ID}::${options.idempotencyKey}`;
      const fingerprint = canonicalFingerprint(payload);
      const existing = this.idempotencyKeys.get(scopedKey);
      if (existing) {
        if (existing.fingerprint !== fingerprint) {
          throw new SentinelApiError(
            "Idempotency-Key was already used with a different request payload.",
            409,
            "IDEMPOTENCY_CONFLICT",
          );
        }
        return existing.incident;
      }
      this.sequence += 1;
      const now = new Date().toISOString();
      const severity = payload.reported_severity ?? "medium";
      const created: Incident = {
        incident_id: makeUuidLike("8a1c6f42", this.sequence),
        organization_id: payload.organization_id || DEMO_ORG_ID,
        created_by: DEMO_USER_ID,
        title: payload.title,
        service_name: payload.service_name,
        environment: payload.environment,
        description: payload.description,
        error_logs: payload.error_logs,
        reported_severity: severity,
        classified_severity: severity,
        status: "open",
        metadata: payload.metadata ?? {},
        created_at: now,
        updated_at: now,
      };
      this.incidents = [created, ...this.incidents];
      this.idempotencyKeys.set(scopedKey, { fingerprint, incident: created });
      return created;
    }
    this.sequence += 1;
    const now = new Date().toISOString();
    const severity = payload.reported_severity ?? "medium";
    const created: Incident = {
      incident_id: makeUuidLike("8a1c6f42", this.sequence),
      organization_id: payload.organization_id || DEMO_ORG_ID,
      created_by: DEMO_USER_ID,
      title: payload.title,
      service_name: payload.service_name,
      environment: payload.environment,
      description: payload.description,
      error_logs: payload.error_logs,
      reported_severity: severity,
      classified_severity: severity,
      status: "open",
      metadata: payload.metadata ?? {},
      created_at: now,
      updated_at: now,
    };
    this.incidents = [created, ...this.incidents];
    return created;
  }

  async analyzeIncident(
    incidentId: string,
    payload: AnalyzeIncidentRequest,
  ): Promise<IncidentAnalysisResponse> {
    const incident = this.incidents.find((item) => item.incident_id === incidentId);
    if (!incident) {
      throw new SentinelApiError(`Incident ${incidentId} not found`, 404, "NOT_FOUND");
    }
    const analysis = this.buildAnalysis(
      incident,
      payload.memory_enabled,
      payload.include_reflect,
      payload.max_recalled_memories ?? 5,
    );
    const existing = this.analyses.get(incidentId) ?? [];
    this.analyses.set(incidentId, [analysis, ...existing]);
    incident.classified_severity = analysis.severity;
    if (incident.status === "open") {
      incident.status = "investigating";
    }
    incident.updated_at = new Date().toISOString();
    return analysis;
  }

  async submitFeedback(
    incidentId: string,
    payload: SubmitFeedbackRequest,
  ): Promise<SubmitFeedbackResponse> {
    const incident = this.incidents.find((item) => item.incident_id === incidentId);
    if (!incident) {
      throw new SentinelApiError(`Incident ${incidentId} not found`, 404, "NOT_FOUND");
    }
    this.sequence += 1;
    const now = new Date().toISOString();
    const feedbackId = makeUuidLike("99887766", this.sequence);
    const memoryRefId = payload.retain_in_memory ? `mem_sim_${this.sequence}` : null;

    const verifiedResolution =
      payload.outcome === "resolved" &&
      Boolean(payload.confirmed_root_cause?.trim() || payload.successful_fix?.trim());

    const record: FeedbackRecord = {
      ...payload,
      feedback_id: feedbackId,
      incident_id: incidentId,
      retained_in_memory: payload.retain_in_memory,
      memory_retained: payload.retain_in_memory,
      memory_reference_id: memoryRefId,
      created_at: now,
    };

    const existingFeedback = this.feedbackByIncident.get(incidentId) ?? [];
    this.feedbackByIncident.set(incidentId, [record, ...existingFeedback]);

    if (verifiedResolution) {
      incident.status = "resolved";
    }
    incident.updated_at = now;

    if (payload.retain_in_memory && memoryRefId) {
      const tokens = `${incident.service_name} ${incident.title} ${payload.confirmed_root_cause ?? ""}`
        .toLowerCase()
        .split(/\W+/)
        .filter((tok) => tok.length >= 3);

      this.retainedMemories.unshift({
        memory_id: memoryRefId,
        incident_id: incidentId,
        service_name: incident.service_name,
        summary:
          payload.successful_fix ||
          payload.confirmed_root_cause ||
          payload.engineer_notes ||
          `Observation (${payload.outcome}) for ${incident.service_name}`,
        outcome: payload.outcome,
        confirmed_root_cause: payload.confirmed_root_cause ?? "",
        successful_fix: payload.successful_fix ?? "",
        failed_fixes: payload.failed_fixes,
        verified: verifiedResolution,
        recorded_at: now,
        keywords: Array.from(new Set(tokens)),
      });

      const refs = this.memoryReferencesByIncident.get(incidentId) ?? [];
      refs.unshift({
        memory_reference_id: makeUuidLike("44445555", this.sequence),
        operation: "retain",
        hindsight_document_id: memoryRefId,
        verified: verifiedResolution,
        summary:
          payload.successful_fix ??
          payload.confirmed_root_cause ??
          payload.engineer_notes ??
          "Engineer feedback observation retained",
        created_at: now,
        incident_id: incidentId,
        service_name: incident.service_name,
        confirmed_root_cause: payload.confirmed_root_cause,
        successful_fix: payload.successful_fix,
        failed_fixes: payload.failed_fixes,
      });
      this.memoryReferencesByIncident.set(incidentId, refs);
    }

    return {
      feedback_id: feedbackId,
      incident_id: incidentId,
      outcome: payload.outcome,
      memory_retained: payload.retain_in_memory,
      memory_reference_id: memoryRefId,
      warnings: payload.retain_in_memory
        ? ["[MOCK ADAPTER] Retained in local demo memory state (connect backend for Hindsight Cloud)."]
        : [],
      created_at: now,
    };
  }

  async getIncidentMemories(
    incidentId: string,
    refresh = false,
  ): Promise<IncidentMemoriesResponse> {
    const incident = this.incidents.find((item) => item.incident_id === incidentId);
    if (!incident) {
      throw new SentinelApiError(`Incident ${incidentId} not found`, 404, "NOT_FOUND");
    }
    const items = this.memoryReferencesByIncident.get(incidentId) ?? [];
    if (!refresh) {
      return {
        incident_id: incidentId,
        bank_id: `sentinel-org-${incident.organization_id}`,
        items,
      };
    }
    const matches = this.matchMemories(incident, 5);
    const liveRecall: RecalledMemory[] = matches.map((entry, idx) => ({
      memory_id: entry.memory_id,
      incident_ref: entry.incident_id,
      service_name: entry.service_name,
      summary: entry.summary,
      outcome: entry.outcome,
      relevance_score: Number(Math.max(0.76, 0.93 - idx * 0.06).toFixed(2)),
      verified: entry.verified,
      recorded_at: entry.recorded_at,
      confirmed_root_cause: entry.confirmed_root_cause,
      successful_fix: entry.successful_fix,
      failed_fixes: entry.failed_fixes,
    }));
    const liveReflect = matches.length
      ? `[MOCK ADAPTER] Across ${matches.length} prior record(s) for ${incident.service_name}: review "${matches[0].confirmed_root_cause || matches[0].summary}"${matches[0].failed_fixes.length ? ` and avoid "${matches[0].failed_fixes[0]}"` : ""}.`
      : null;
    return {
      incident_id: incidentId,
      bank_id: `sentinel-org-${incident.organization_id}`,
      items,
      live_recall: liveRecall,
      live_reflect: liveReflect,
      live_recall_status: "success",
      live_reflect_status: "success",
      warnings: [
        "[MOCK ADAPTER] Simulated recall/reflect trace from local browser demo state.",
      ],
    };
  }

  async compareDemo(payload: DemoCompareRequest): Promise<DemoCompareResponse> {
    const incident = this.incidents.find((item) => item.incident_id === payload.incident_id);
    if (!incident) {
      throw new SentinelApiError(`Incident ${payload.incident_id} not found`, 404, "NOT_FOUND");
    }

    const withoutMemory = this.buildAnalysis(incident, false, false);
    const withMemory = this.buildAnalysis(incident, true, payload.include_reflect);

    const linkedIds = Array.from(
      new Set(
        withMemory.recalled_memories
          .map((m) => m.incident_ref)
          .filter((id): id is string => Boolean(id)),
      ),
    );
    const linkedFeedback = linkedIds.flatMap((id) => this.feedbackByIncident.get(id) ?? []);

    return {
      incident_id: payload.incident_id,
      without_memory: withoutMemory,
      with_memory: withMemory,
      observable_differences: {
        recalled_memory_count: withMemory.recalled_memories.length,
        evidence_reference_count: withMemory.evidence_references.length,
        had_reflection_insight: withMemory.evidence_references.some(
          (ref) => ref.type === "hindsight_reflect",
        ),
      },
      generated_at: new Date().toISOString(),
      linked_feedback: linkedFeedback,
    };
  }

  async getAuthContext(): Promise<AuthContextResponse> {
    return {
      user_id: DEMO_USER_ID,
      email: "nikhil@sentinel-ops.local",
      membership_status: "resolved",
      active_organization_id: DEMO_ORG_ID,
      active_organization_name: "SENTINEL Ops Demo Org",
      role: "owner",
      hindsight_bank_id: `sentinel-org-${DEMO_ORG_ID}`,
      organizations: [
        {
          organization_id: DEMO_ORG_ID,
          name: "SENTINEL Ops Demo Org",
          role: "owner",
          is_demo: true,
          hindsight_bank_id: `sentinel-org-${DEMO_ORG_ID}`,
        },
      ],
      message: null,
    };
  }

  async processMessage(
    payload: MessageProcessRequest,
    options: CreateIncidentOptions = {},
  ): Promise<MessageProcessResponse> {
    const text = payload.message.trim();
    const orgId = payload.organization_id || DEMO_ORG_ID;
    const bankId = `sentinel-org-${orgId}`;
    const lower = text.toLowerCase();
    const now = new Date().toISOString();

    let intent: MessageIntent = "general_conversation";
    if (/(breach|ransomware|exfiltrat|sql injection|unauthorized access|compromised|xss|rce)/i.test(text)) {
      intent = "security_incident";
    } else if (/(cve-|threat report|threat intel|ioc|phishing campaign)/i.test(text)) {
      intent = "threat_report";
    } else if (/(brute force|suspicious|anomalous|port scan|failed login)/i.test(text)) {
      intent = "suspicious_activity";
    } else if (/(outage|oomkilled|crash|database down|hikaripool|connection refused)/i.test(text)) {
      intent = "system_failure";
    } else if (/(500|502|503|504|timeout|latency|error|failing|degraded)/i.test(text) || payload.error_logs) {
      intent = "operational_incident";
    } else if (payload.incident_id && /^(update|status update)\s*:/i.test(text)) {
      intent = "incident_update";
    } else if (payload.incident_id && text.endsWith("?")) {
      intent = "follow_up_message";
    } else if (/^(hi|hello|hey|thanks|thank you|help|ok|okay)\b/i.test(lower)) {
      intent = "general_conversation";
    }

    const isIncidentIntent =
      intent === "security_incident" ||
      intent === "operational_incident" ||
      intent === "suspicious_activity" ||
      intent === "system_failure" ||
      intent === "threat_report";

    if (!isIncidentIntent) {
      return {
        message_id: `mock-msg-${Date.now()}`,
        intent,
        confidence: 0.9,
        classification_method: "deterministic_rules",
        matched_signals: ["mock_adapter_classifier"],
        organization_id: orgId,
        hindsight_bank_id: bankId,
        processing_steps: [
          { step: "authenticate_and_scope", status: "completed", detail: `[MOCK ADAPTER] Scoped to ${bankId}.` },
          { step: "classify_intent", status: "completed", detail: `Classified as '${intent}'.` },
          { step: "groq_analysis", status: "skipped", detail: "Skipped LLM for non-incident message." },
          { step: "incident_persistence", status: "skipped", detail: "No incident created." },
        ],
        reply:
          "[MOCK ADAPTER] No new incident was created for this conversational/contextual message. Describe an incident, threat, suspicious activity, or paste error logs to run automatic triage.",
        incident_created: false,
        incident_id: payload.incident_id ?? null,
        incident: null,
        analysis: null,
        replayed: false,
        groq_called: false,
        hindsight_recalled: false,
        memory_retained: false,
        warnings: ["[MOCK ADAPTER] Processed locally in browser demo mode."],
        provider_status: { groq_configured: false, hindsight_configured: false, supabase_configured: false },
        created_at: now,
      };
    }

    const created = await this.createIncident(
      {
        organization_id: orgId,
        title: text.split("\n")[0].slice(0, 120) || "Reported incident",
        service_name: payload.service_name || "unspecified-service",
        environment: payload.environment ?? "production",
        description: text.length >= 10 ? text : `Incident reported: ${text}`,
        error_logs: payload.error_logs?.trim() || text,
        reported_severity: intent === "security_incident" ? "critical" : "high",
      },
      options,
    );
    const analysis = await this.analyzeIncident(created.incident_id, {
      memory_enabled: payload.memory_enabled ?? true,
      include_reflect: payload.include_reflect ?? true,
      max_recalled_memories: 5,
    });
    return {
      message_id: `mock-msg-${Date.now()}`,
      intent,
      confidence: 0.85,
      classification_method: "deterministic_rules",
      matched_signals: ["mock_adapter_classifier"],
      organization_id: orgId,
      hindsight_bank_id: bankId,
      processing_steps: [
        { step: "authenticate_and_scope", status: "completed", detail: `[MOCK ADAPTER] Scoped to ${bankId}.` },
        { step: "classify_intent", status: "completed", detail: `Classified as '${intent}'.` },
        { step: "incident_persistence", status: "completed", detail: `Created mock incident ${created.incident_id}.` },
        { step: "groq_analysis", status: "completed", detail: "Simulated analysis via Mock API Adapter." },
        { step: "hindsight_retain", status: "skipped", detail: "Only verified feedback is retained in Hindsight." },
      ],
      reply: `[MOCK ADAPTER] Automatically created mock incident #${created.incident_id.slice(0, 8)} and ran simulated analysis. ${analysis.summary}`,
      incident_created: true,
      incident_id: created.incident_id,
      incident: created,
      analysis,
      replayed: false,
      groq_called: true,
      hindsight_recalled: payload.memory_enabled ?? true,
      memory_retained: false,
      warnings: ["[MOCK ADAPTER] Simulated intake result — live backend is not connected."],
      provider_status: { groq_configured: false, hindsight_configured: false, supabase_configured: false },
      created_at: now,
    };
  }

  async getMetrics(organizationId = DEMO_ORG_ID): Promise<OperationalMetricsResponse> {
    const severityBreakdown: Record<Severity, number> = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
    };
    for (const item of this.incidents) {
      const sev = item.classified_severity ?? item.reported_severity ?? "medium";
      severityBreakdown[sev] += 1;
    }

    const allFeedback = Array.from(this.feedbackByIncident.values()).flat();
    const helpfulCount = allFeedback.filter((fb) => fb.recommendation_helpful).length;

    return {
      organization_id: organizationId,
      total_incidents: this.incidents.length,
      resolved_incidents: this.incidents.filter((item) => item.status === "resolved").length,
      verified_memories_retained: this.retainedMemories.filter((m) => m.verified).length,
      severity_breakdown: severityBreakdown,
      helpful_feedback_count: helpfulCount,
      total_feedback_count: allFeedback.length,
      generated_at: new Date().toISOString(),
    };
  }

  async listOrganizationMembers(organizationId: string): Promise<OrganizationMembersResponse> {
    return {
      organization_id: organizationId,
      organization_name: "SENTINEL Ops Demo Org",
      hindsight_bank_id: `sentinel-org-${organizationId}`,
      items: [...this.teamMembers],
      total: this.teamMembers.length,
    };
  }

  async createInvitation(
    organizationId: string,
    payload: CreateInvitationRequest,
  ): Promise<CreateInvitationResponse> {
    const email = payload.email.trim().toLowerCase();
    if (this.invitations.some((i) => i.organization_id === organizationId && i.email === email && i.status === "pending")) {
      throw new SentinelApiError(
        "An active pending invitation already exists for this email.",
        409,
        "DUPLICATE_INVITATION",
      );
    }
    this.sequence += 1;
    const now = new Date();
    const expiresAt = new Date(now.getTime() + (payload.expires_in_hours ?? 72) * 3600_000);
    const invitation: OrganizationInvitationItem = {
      invitation_id: makeUuidLike("99990000", this.sequence),
      organization_id: organizationId,
      email,
      role: payload.role,
      status: "pending",
      invited_by: DEMO_USER_ID,
      accepted_by: null,
      accepted_at: null,
      revoked_by: null,
      revoked_at: null,
      expires_at: expiresAt.toISOString(),
      created_at: now.toISOString(),
    };
    this.invitations.unshift(invitation);
    const mockToken = `mock-demo-invite-token-${this.sequence}`;
    return {
      invitation,
      invite_token: mockToken,
      invite_path: `/invite/${mockToken}`,
      email_delivery_configured: false,
      notice: "[MOCK ADAPTER] Local demo invitation only — connect live backend for persistent invites.",
    };
  }

  async listInvitations(organizationId: string): Promise<OrganizationInvitationsResponse> {
    const items = this.invitations.filter(
      (i) => i.organization_id === organizationId && i.status === "pending",
    );
    return { organization_id: organizationId, items, total: items.length };
  }

  async revokeInvitation(
    organizationId: string,
    invitationId: string,
  ): Promise<OrganizationInvitationItem> {
    const found = this.invitations.find(
      (i) => i.organization_id === organizationId && i.invitation_id === invitationId,
    );
    if (!found) {
      throw new SentinelApiError("Invitation was not found.", 404, "INVITATION_NOT_FOUND");
    }
    found.status = "revoked";
    found.revoked_by = DEMO_USER_ID;
    found.revoked_at = new Date().toISOString();
    return { ...found };
  }

  async acceptInvitation(): Promise<AcceptInvitationResponse> {
    throw new SentinelApiError(
      "Invitation acceptance requires the live backend API and authenticated Supabase session.",
      501,
      "LIVE_BACKEND_REQUIRED",
    );
  }

  async updateMemberRole(
    organizationId: string,
    memberUserId: string,
    payload: UpdateMemberRoleRequest,
  ): Promise<UpdateMemberRoleResponse> {
    const member = this.teamMembers.find((m) => m.user_id === memberUserId);
    if (!member) {
      throw new SentinelApiError("Member not found.", 404, "MEMBER_NOT_FOUND");
    }
    if (member.role === "owner") {
      throw new SentinelApiError("The organization owner cannot be demoted.", 409, "LAST_OWNER_PROTECTED");
    }
    member.role = payload.role;
    return {
      organization_id: organizationId,
      user_id: memberUserId,
      role: payload.role,
      joined_at: member.joined_at,
    };
  }

  async removeMember(
    organizationId: string,
    memberUserId: string,
  ): Promise<RemoveMemberResponse> {
    const idx = this.teamMembers.findIndex((m) => m.user_id === memberUserId);
    if (idx === -1) {
      throw new SentinelApiError("Member not found.", 404, "MEMBER_NOT_FOUND");
    }
    if (this.teamMembers[idx].role === "owner") {
      throw new SentinelApiError("The organization owner cannot be removed.", 409, "LAST_OWNER_PROTECTED");
    }
    const [removed] = this.teamMembers.splice(idx, 1);
    return {
      organization_id: organizationId,
      user_id: memberUserId,
      removed_role: removed.role,
      removed: true,
    };
  }

  async createPersonalWorkspace(): Promise<OrganizationMembershipItem> {
    throw new SentinelApiError(
      "Creating a personal workspace requires the live backend API and authenticated Supabase session.",
      501,
      "LIVE_BACKEND_REQUIRED",
    );
  }

  async getOrganizationMemoryStatus(
    organizationId: string,
  ): Promise<OrganizationMemoryStatusResponse> {
    return {
      bank_id: `sentinel-org-${organizationId}`,
      provider_key_configured: false,
      bank_exists: null,
      checked_at: new Date().toISOString(),
    };
  }
}
