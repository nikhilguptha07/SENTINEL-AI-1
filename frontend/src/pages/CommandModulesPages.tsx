import { useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  Bot,
  Check,
  Copy,
  FileBarChart2,
  Radio,
  Server,
  Sparkles,
} from "lucide-react";
import { EmptyState } from "@/components/common/EmptyState";
import { SeverityBadge, StatusBadge } from "@/components/common/SeverityBadge";
import { IncidentCard } from "@/components/shared/IncidentCard";
import { StatusIndicator } from "@/components/shared/StatusIndicator";
import {
  Alert,
  Badge,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  ResponsiveTable,
  Select,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui";
import { useSentinelStore } from "@/hooks/useSentinelStore";
import { buildAnalyzeIncidentPayload } from "@/services/sentinelService";
import { selectLatestFeedback } from "@/hooks/sentinelCacheUtils";
import { formatTimestamp, shortId } from "@/lib/utils";
import type { ConversationTurn, EnvironmentName, MessageProcessResponse } from "@/types/api";

export function LiveMonitoringPage() {
  const {
    incidents,
    dataOrigin,
    hindsightBankId,
    realtimeStatus,
    realtimeLastEventAt,
    realtimeEventCount,
    realtimeError,
    refreshDashboard,
    loadingData,
    setSelectedIncidentId,
    setActivePage,
  } = useSentinelStore();

  const isMock = dataOrigin === "mock_adapter";
  const indicatorTone: "online" | "warning" | "offline" = isMock
    ? "warning"
    : realtimeStatus === "connected"
      ? "online"
      : realtimeStatus === "connecting" ||
          realtimeStatus === "reconnecting" ||
          realtimeStatus === "fallback_polling"
        ? "warning"
        : "offline";

  const indicatorLabel = isMock
    ? "Mock Stream Active"
    : realtimeStatus === "connected"
      ? "WebSocket Live Connected"
      : realtimeStatus === "connecting"
        ? "WebSocket Connecting..."
        : realtimeStatus === "reconnecting"
          ? "Reconnecting (REST Fallback Active)"
          : realtimeStatus === "fallback_polling"
            ? "REST Polling Fallback Active"
            : "Stream Disconnected";

  return (
    <div className="space-y-5">
      {!isMock && realtimeStatus === "connected" ? (
        <Alert variant="success" title="Organization-Scoped WebSocket Stream Connected">
          Receiving real-time <code>incident.created</code>, <code>incident.updated</code>, and{" "}
          <code>analysis.completed</code> events for{" "}
          <code className="font-mono">{hindsightBankId ?? "your organization"}</code>. REST polling
          remains available as automatic fallback.
          {realtimeEventCount > 0 && realtimeLastEventAt
            ? ` (${realtimeEventCount} event(s) received · last at ${formatTimestamp(realtimeLastEventAt)})`
            : ""}
        </Alert>
      ) : (
        <Alert
          variant={realtimeError ? "warning" : "info"}
          title={
            isMock
              ? "Local Mock Demo Stream"
              : realtimeStatus === "fallback_polling"
                ? "REST Polling Fallback Active"
                : "WebSocket Connection Status"
          }
        >
          {isMock
            ? "Displaying Mock Demo Adapter data. Connect to the live FastAPI backend with a verified Supabase organization to stream real-time WebSocket events."
            : realtimeError
              ? `${realtimeError} Falling back to periodic REST polling (/api/v1/incidents).`
              : "Connecting to authenticated WebSocket stream (/api/v1/ws/incidents) with automatic REST polling fallback."}
        </Alert>
      )}

      <Card variant="elevated">
        <CardHeader className="flex-row flex-wrap items-center justify-between gap-3 space-y-0">
          <div>
            <CardTitle className="flex items-center gap-2">
              <Radio className="h-4 w-4 text-accent" aria-hidden="true" />
              <span>Active Incident Stream</span>
            </CardTitle>
            <CardDescription>
              Monitor open, investigating, and resolved incidents across services
            </CardDescription>
          </div>
          <div className="flex items-center gap-3">
            <StatusIndicator tone={indicatorTone} label={indicatorLabel} />
            <Button size="sm" variant="glass" loading={loadingData} onClick={() => void refreshDashboard()}>
              Refresh Stream
            </Button>
          </div>
        </CardHeader>

        <CardContent className="grid gap-4 md:grid-cols-2">
          {incidents.length === 0 ? (
            <div className="md:col-span-2">
              <EmptyState
                icon={Radio}
                title="No active incidents"
                description="Incidents submitted in this organization will appear here."
              />
            </div>
          ) : (
            incidents.map((item) => (
              <IncidentCard
                key={item.incident_id}
                incident={item}
                onAnalyze={(id) => {
                  setSelectedIncidentId(id);
                  setActivePage("analysis");
                }}
                onFeedback={(id) => {
                  setSelectedIncidentId(id);
                  setActivePage("feedback");
                }}
              />
            ))
          )}
        </CardContent>
      </Card>
    </div>
  );
}

export function AiAnalystPage() {
  const {
    user,
    orgContextStatus,
    orgContextMessage,
    hindsightBankId,
    incidents,
    incidentDetails,
    selectedIncidentId,
    setSelectedIncidentId,
    loadIncidentDetail,
    runAnalysis,
    processUserMessage,
    actionLoading,
    setActivePage,
  } = useSentinelStore();

  const [intakeMessage, setIntakeMessage] = useState("");
  const [intakeService, setIntakeService] = useState("");
  const [intakeEnvironment, setIntakeEnvironment] = useState<EnvironmentName>("production");
  const [intakeLogs, setIntakeLogs] = useState("");
  const [attachSelectedIncident, setAttachSelectedIncident] = useState(false);
  const [intakeResult, setIntakeResult] = useState<MessageProcessResponse | null>(null);
  const [conversation, setConversation] = useState<ConversationTurn[]>([]);
  const [intakeError, setIntakeError] = useState<string | null>(null);
  const intakeSubmittingRef = useRef(false);
  const intakeIdemRef = useRef<{ fingerprint: string; key: string } | null>(null);

  const detail = incidentDetails[selectedIncidentId];
  const analysis = intakeResult?.analysis ?? detail?.latest_analysis ?? null;
  const missingOrgMembership = orgContextStatus === "missing_membership";

  useEffect(() => {
    if (selectedIncidentId && !detail) {
      void loadIncidentDetail(selectedIncidentId);
    }
  }, [detail, loadIncidentDetail, selectedIncidentId]);

  const handleSubmitMessage = async (event: React.FormEvent) => {
    event.preventDefault();
    if (intakeSubmittingRef.current || actionLoading || missingOrgMembership) return;
    const trimmed = intakeMessage.trim();
    if (!trimmed) {
      setIntakeError("Enter a message, question, alert, or incident description first.");
      return;
    }
    setIntakeError(null);
    const payload = {
      message: trimmed,
      incident_id: attachSelectedIncident && selectedIncidentId ? selectedIncidentId : undefined,
      service_name: intakeService.trim() || undefined,
      environment: intakeEnvironment,
      error_logs: intakeLogs.trim() || undefined,
      memory_enabled: true,
      include_reflect: true,
      conversation_history: conversation.slice(-8),
    };
    const fingerprint = JSON.stringify(payload);
    if (!intakeIdemRef.current || intakeIdemRef.current.fingerprint !== fingerprint) {
      const generatedKey =
        typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
          ? `msg-${crypto.randomUUID()}`
          : `msg-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
      intakeIdemRef.current = { fingerprint, key: generatedKey };
    }

    intakeSubmittingRef.current = true;
    try {
      const result = await processUserMessage(payload, {
        idempotencyKey: intakeIdemRef.current.key,
      });
      if (!result) return;
      intakeIdemRef.current = null;
      setIntakeResult(result);
      setConversation((prev) => [
        ...prev.slice(-8),
        { role: "user", content: trimmed.slice(0, 1500) },
        { role: "assistant", content: result.reply.slice(0, 1500) },
      ]);
      setIntakeMessage("");
      setIntakeLogs("");
    } finally {
      intakeSubmittingRef.current = false;
    }
  };

  return (
    <div className="space-y-5">
      {missingOrgMembership || orgContextStatus === "lookup_error" ? (
        <Alert
          variant="error"
          title={
            missingOrgMembership
              ? "Organization Membership Required"
              : "Organization Context Unverified"
          }
        >
          {orgContextMessage ??
            "Your account does not belong to an organization yet. Ask an administrator to add your user to organization_members."}
        </Alert>
      ) : null}

      {/* Automatic Message Intake & AI Processing Pipeline */}
      <Card variant="holographic">
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <CardTitle className="flex items-center gap-2 text-base">
                <Bot className="h-4 w-4 text-accent" aria-hidden="true" />
                <span>Automatic AI Message Intake & Triage</span>
              </CardTitle>
              <CardDescription>
                Every message is automatically classified, scoped to{" "}
                <code className="font-mono">
                  {hindsightBankId ||
                    (user?.organizationId
                      ? `sentinel-org-${user.organizationId}`
                      : "no verified bank")}
                </code>
                , checked against Hindsight memory, and analyzed with Groq when warranted — no
                separate Analyze click required.
              </CardDescription>
            </div>
            <Button size="sm" variant="glass" onClick={() => setActivePage("compare")}>
              Compare Memory ON/OFF
            </Button>
          </div>
        </CardHeader>
        <CardContent>
          <form onSubmit={(e) => void handleSubmitMessage(e)} className="space-y-3">
            {intakeError ? (
              <Alert variant="error" title="Message Validation Error">
                {intakeError}
              </Alert>
            ) : null}

            <div className="space-y-1.5">
              <label htmlFor="ai-intake-message" className="text-xs font-medium text-secondary">
                Message, alert, threat report, or question
              </label>
              <textarea
                id="ai-intake-message"
                rows={3}
                value={intakeMessage}
                onChange={(e) => setIntakeMessage(e.target.value)}
                placeholder="e.g., Payment API returning HTTP 503 with HikariPool timeouts since deploy v2.14.3..."
                className="w-full rounded-xl border border-[var(--border-subtle)] bg-canvas/80 px-3 py-2 text-sm text-primary placeholder:text-muted focus:border-accent focus:outline-none"
              />
            </div>

            <div className="grid gap-3 sm:grid-cols-3">
              <div className="space-y-1">
                <label htmlFor="ai-intake-service" className="text-[11px] font-medium text-secondary">
                  Service (optional)
                </label>
                <input
                  id="ai-intake-service"
                  value={intakeService}
                  onChange={(e) => setIntakeService(e.target.value)}
                  placeholder="payment-service"
                  className="w-full rounded-lg border border-[var(--border-subtle)] bg-canvas/80 px-3 py-1.5 text-xs text-primary placeholder:text-muted focus:border-accent focus:outline-none"
                />
              </div>
              <div className="space-y-1">
                <label htmlFor="ai-intake-env" className="text-[11px] font-medium text-secondary">
                  Environment
                </label>
                <Select
                  id="ai-intake-env"
                  value={intakeEnvironment}
                  onChange={(e) => setIntakeEnvironment(e.target.value as EnvironmentName)}
                >
                  <option value="production">production</option>
                  <option value="staging">staging</option>
                  <option value="development">development</option>
                </Select>
              </div>
              <div className="flex items-end pb-1">
                <label className="flex items-center gap-2 text-xs text-secondary">
                  <input
                    type="checkbox"
                    checked={attachSelectedIncident}
                    disabled={!selectedIncidentId}
                    onChange={(e) => setAttachSelectedIncident(e.target.checked)}
                  />
                  <span>Attach selected incident context</span>
                </label>
              </div>
            </div>

            <div className="space-y-1">
              <label htmlFor="ai-intake-logs" className="text-[11px] font-medium text-secondary">
                Sanitized Error Logs (optional)
              </label>
              <textarea
                id="ai-intake-logs"
                rows={2}
                value={intakeLogs}
                onChange={(e) => setIntakeLogs(e.target.value)}
                placeholder="Paste sanitized log lines (secrets and PII are redacted automatically)."
                className="w-full rounded-lg border border-[var(--border-subtle)] bg-canvas/80 px-3 py-1.5 font-mono text-xs text-primary placeholder:text-muted focus:border-accent focus:outline-none"
              />
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3">
              <p className="text-[11px] text-secondary">
                Ordinary conversation skips Groq & incident creation. Incident/security messages
                auto-persist and trigger Hindsight recall + Groq analysis.
              </p>
              <Button type="submit" loading={actionLoading} disabled={missingOrgMembership}>
                <Sparkles className="h-4 w-4" aria-hidden="true" />
                <span>{actionLoading ? "Processing Automatically..." : "Send & Auto-Process"}</span>
              </Button>
            </div>
          </form>

          {intakeResult ? (
            <div className="mt-4 space-y-3 border-t border-[var(--border-subtle)] pt-4">
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <Badge variant="indigo">
                  Intent: {intakeResult.intent.replace(/_/g, " ")}
                </Badge>
                <Badge variant={intakeResult.incident_created ? "emerald" : "neutral"}>
                  {intakeResult.incident_created
                    ? `Incident Created (#${shortId(intakeResult.incident_id ?? "")})`
                    : intakeResult.replayed
                      ? "Idempotent Replay"
                      : "No Incident Created"}
                </Badge>
                <Badge variant={intakeResult.groq_called ? "teal" : "neutral"}>
                  Groq: {intakeResult.groq_called ? "Invoked" : "Skipped"}
                </Badge>
                <Badge variant={intakeResult.hindsight_recalled ? "teal" : "neutral"}>
                  Hindsight Recall: {intakeResult.hindsight_recalled ? "Executed" : "Skipped/Degraded"}
                </Badge>
                <Badge variant="neutral">
                  Memory Retained: {intakeResult.memory_retained ? "Yes" : "No (Feedback Only)"}
                </Badge>
              </div>

              <div className="rounded-xl border border-[var(--border-subtle)] bg-canvas/70 p-3 text-sm text-primary">
                {intakeResult.reply}
              </div>

              {intakeResult.warnings.length > 0 ? (
                <Alert variant="warning" title="Intake Warnings">
                  <ul className="list-disc space-y-0.5 pl-4">
                    {intakeResult.warnings.map((w, idx) => (
                      <li key={idx}>{w}</li>
                    ))}
                  </ul>
                </Alert>
              ) : null}

              <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
                {intakeResult.processing_steps.map((step) => (
                  <div
                    key={step.step}
                    className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-secondary)] px-3 py-2 text-[11px]"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-primary">{step.step}</span>
                      <Badge
                        variant={
                          step.status === "completed"
                            ? "emerald"
                            : step.status === "failed"
                              ? "rose"
                              : step.status === "degraded"
                                ? "amber"
                                : "neutral"
                        }
                      >
                        {step.status}
                      </Badge>
                    </div>
                    <p className="mt-1 text-secondary">{step.detail}</p>
                  </div>
                ))}
              </div>
            </div>
          ) : null}
        </CardContent>
      </Card>

      {/* Existing Incident Re-Analysis Controls */}
      <Card variant="elevated">
        <CardContent className="flex flex-col gap-4 pt-5 sm:flex-row sm:items-end">
          <div className="flex-1 space-y-1.5">
            <label htmlFor="analyst-select" className="text-xs font-medium text-secondary">
              Inspect or Re-analyze Existing Incident
            </label>
            <Select
              id="analyst-select"
              value={selectedIncidentId}
              onChange={(e) => setSelectedIncidentId(e.target.value)}
            >
              {incidents.map((item) => (
                <option key={item.incident_id} value={item.incident_id}>
                  [{item.severity.toUpperCase()}] {item.service_name} — {item.title}
                </option>
              ))}
            </Select>
          </div>

          <Button
            loading={actionLoading}
            disabled={!selectedIncidentId || missingOrgMembership}
            onClick={() =>
              selectedIncidentId &&
              void runAnalysis(selectedIncidentId, buildAnalyzeIncidentPayload({ memoryEnabled: true }))
            }
          >
            <Sparkles className="h-4 w-4" aria-hidden="true" />
            <span>Re-run Diagnosis</span>
          </Button>
        </CardContent>
      </Card>

      {analysis ? (
        <div className="grid gap-5 lg:grid-cols-2">
          <Card variant="glass">
            <CardHeader>
              <CardTitle>AI Diagnosis & Hypotheses</CardTitle>
              <CardDescription>
                Model:{" "}
                {analysis.analysis_status === "failed"
                  ? "None (analysis failed)"
                  : analysis.model_used ?? "Groq structured triage"}
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              {analysis.analysis_status === "failed" ? (
                <Alert variant="error" title="AI Analysis Failed">
                  Groq synthesis could not complete; no hypotheses were fabricated.
                </Alert>
              ) : analysis.analysis_status === "degraded_no_memory" ? (
                <Alert variant="warning" title="Hindsight Memory Unavailable">
                  Analysis ran without historical recall/reflect evidence.
                </Alert>
              ) : null}
              {analysis.warnings.length > 0 ? (
                <Alert variant="warning" title="Warnings">
                  <ul className="list-disc space-y-0.5 pl-4">
                    {analysis.warnings.map((w, idx) => (
                      <li key={idx}>{w}</li>
                    ))}
                  </ul>
                </Alert>
              ) : null}
              <p className="text-sm text-primary">{analysis.summary}</p>
              {analysis.root_cause_hypotheses.map((hyp, i) => (
                <div key={i} className="rounded-xl border border-[var(--border-subtle)] bg-canvas/60 p-3 text-xs">
                  <Badge variant={hyp.is_verified ? "teal" : "amber"}>
                    {hyp.is_verified ? "Verified" : "Unverified Hypothesis"}
                  </Badge>
                  <p className="mt-1.5 font-semibold text-primary">{hyp.hypothesis}</p>
                  <p className="mt-1 text-secondary">{hyp.rationale}</p>
                </div>
              ))}
            </CardContent>
          </Card>

          <Card variant="glass">
            <CardHeader>
              <CardTitle>Retrieved Memory Evidence</CardTitle>
              <CardDescription>Traceable evidence supporting AI recommendations</CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              {analysis.recalled_memories.length === 0 ? (
                <p className="text-xs text-secondary">No historical memories recalled for this run.</p>
              ) : (
                analysis.recalled_memories.map((mem) => (
                  <div key={mem.memory_id} className="rounded-xl border border-accent/30 bg-accent/10 p-3 text-xs">
                    <p className="font-mono text-accent">{mem.memory_id}</p>
                    <p className="mt-1 text-primary">{mem.summary}</p>
                  </div>
                ))
              )}
            </CardContent>
          </Card>
        </div>
      ) : null}
    </div>
  );
}

export function AssetManagementPage() {
  const { incidents, metrics, setSelectedIncidentId, setActivePage } = useSentinelStore();

  const assets = useMemo(() => {
    const map = new Map<
      string,
      {
        service: string;
        environment: string;
        totalIncidents: number;
        latestSeverity: (typeof incidents)[number]["severity"];
        latestStatus: (typeof incidents)[number]["status"];
        latestIncidentId: string;
        lastUpdated: string;
      }
    >();

    for (const item of incidents) {
      const key = `${item.service_name}::${item.environment}`;
      const existing = map.get(key);
      if (!existing) {
        map.set(key, {
          service: item.service_name,
          environment: item.environment,
          totalIncidents: 1,
          latestSeverity: item.severity,
          latestStatus: item.status,
          latestIncidentId: item.incident_id,
          lastUpdated: item.updated_at,
        });
      } else {
        existing.totalIncidents += 1;
      }
    }
    return Array.from(map.values());
  }, [incidents]);

  return (
    <div className="space-y-5">
      <Card variant="elevated">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Server className="h-4 w-4 text-accent" aria-hidden="true" />
            <span>Monitored Service Inventory</span>
          </CardTitle>
          <CardDescription>
            Aggregated dynamically from loaded organization incidents
            {metrics && metrics.total_incidents > incidents.length
              ? ` (${incidents.length} of ${metrics.total_incidents} loaded)`
              : ""}
            {" "}(no separate asset endpoint required)
          </CardDescription>
        </CardHeader>
        <CardContent>
          {assets.length === 0 ? (
            <EmptyState
              icon={Server}
              title="No monitored services yet"
              description="Submit an incident to populate your organization service inventory."
            />
          ) : (
            <ResponsiveTable>
            <TableHeader>
              <TableRow>
                <TableHead>Service</TableHead>
                <TableHead>Environment</TableHead>
                <TableHead>Incidents</TableHead>
                <TableHead>Latest Severity</TableHead>
                <TableHead>Latest Status</TableHead>
                <TableHead>Last Event</TableHead>
                <TableHead className="text-right">Action</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {assets.map((asset) => (
                <TableRow key={`${asset.service}-${asset.environment}`}>
                  <TableCell className="font-mono font-semibold text-primary">
                    {asset.service}
                  </TableCell>
                  <TableCell className="text-secondary">{asset.environment}</TableCell>
                  <TableCell className="font-display">{asset.totalIncidents}</TableCell>
                  <TableCell>
                    <SeverityBadge severity={asset.latestSeverity} />
                  </TableCell>
                  <TableCell>
                    <StatusBadge status={asset.latestStatus} />
                  </TableCell>
                  <TableCell className="font-mono text-[11px] text-secondary">
                    {formatTimestamp(asset.lastUpdated)}
                  </TableCell>
                  <TableCell className="text-right">
                    <Button
                      size="sm"
                      variant="glass"
                      onClick={() => {
                        setSelectedIncidentId(asset.latestIncidentId);
                        setActivePage("analysis");
                      }}
                    >
                      <Activity className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>Inspect</span>
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
            </ResponsiveTable>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

export function ReportsAnalyticsPage() {
  const {
    incidents,
    incidentDetails,
    selectedIncidentId,
    setSelectedIncidentId,
    loadIncidentDetail,
  } = useSentinelStore();
  const [copied, setCopied] = useState(false);
  const requestedIdsRef = useRef<Set<string>>(new Set());

  const detail = incidentDetails[selectedIncidentId];
  const latestFeedback = selectLatestFeedback(detail?.feedback_history);

  useEffect(() => {
    if (!selectedIncidentId || detail) return;
    if (requestedIdsRef.current.has(selectedIncidentId)) return;
    requestedIdsRef.current.add(selectedIncidentId);
    let active = true;
    void loadIncidentDetail(selectedIncidentId).then((loaded) => {
      if (!active || !loaded) {
        requestedIdsRef.current.delete(selectedIncidentId);
      }
    });
    return () => {
      active = false;
    };
  }, [detail, loadIncidentDetail, selectedIncidentId]);

  const markdownReport = useMemo(() => {
    if (!detail) return "Select an incident to generate an evidence-grounded post-mortem draft.";
    const analysis = detail.latest_analysis;
    return [
      `# Post-Mortem Draft: ${detail.title}`,
      `- **Incident ID:** ${detail.incident_id}`,
      `- **Service / Environment:** ${detail.service_name} (${detail.environment})`,
      `- **Status:** ${detail.status.toUpperCase()}`,
      `- **Reported / Classified Severity:** ${(detail.classified_severity ?? detail.reported_severity ?? "medium").toUpperCase()}`,
      "",
      "## Observed Symptoms",
      detail.description,
      "",
      "## AI Triage Summary (Unverified Until Confirmed)",
      analysis?.summary ?? "No AI analysis recorded yet.",
      "",
      "## Verified Engineer Outcome",
      latestFeedback
        ? [
            `- **Confirmed Root Cause:** ${latestFeedback.confirmed_root_cause ?? "Pending"}`,
            `- **Successful Fix:** ${latestFeedback.successful_fix ?? "Pending"}`,
            `- **Failed Fixes Noted:** ${latestFeedback.failed_fixes.join("; ") || "None"}`,
            `- **Retained in Hindsight:** ${latestFeedback.retained_in_memory ?? latestFeedback.memory_retained ? "Yes" : "No"}${latestFeedback.memory_reference_id ? ` (${latestFeedback.memory_reference_id})` : ""}`,
          ].join("\n")
        : "No verified engineer feedback recorded yet.",
    ].join("\n");
  }, [detail, latestFeedback]);

  const handleCopy = async () => {
    if (typeof navigator !== "undefined" && navigator.clipboard) {
      await navigator.clipboard.writeText(markdownReport);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    }
  };

  return (
    <div className="space-y-5">
      <Card variant="elevated">
        <CardHeader className="flex-row flex-wrap items-center justify-between gap-3 space-y-0">
          <div>
            <CardTitle className="flex items-center gap-2">
              <FileBarChart2 className="h-4 w-4 text-accent" aria-hidden="true" />
              <span>Incident Post-Mortem Report Generator</span>
            </CardTitle>
            <CardDescription>
              Drafted strictly from observed incident logs, AI analyses, and verified engineer
              feedback (#{shortId(selectedIncidentId)})
            </CardDescription>
          </div>
          <Button size="sm" variant="glass" onClick={() => void handleCopy()}>
            {copied ? <Check className="h-3.5 w-3.5 text-teal-400" /> : <Copy className="h-3.5 w-3.5" />}
            <span>{copied ? "Copied Markdown" : "Copy Report"}</span>
          </Button>
        </CardHeader>

        <CardContent className="space-y-4">
          <Select
            id="report-incident-select"
            name="reportIncidentId"
            value={selectedIncidentId}
            onChange={(e) => setSelectedIncidentId(e.target.value)}
            aria-label="Select incident for post-mortem report"
          >
            {incidents.map((item) => (
              <option key={item.incident_id} value={item.incident_id}>
                [{item.status.toUpperCase()}] {item.service_name} — {item.title}
              </option>
            ))}
          </Select>

          <pre className="max-h-[420px] overflow-auto rounded-xl border border-[var(--border-subtle)] bg-canvas/85 p-4 font-mono text-xs leading-relaxed text-primary">
            {markdownReport}
          </pre>
        </CardContent>
      </Card>
    </div>
  );
}
