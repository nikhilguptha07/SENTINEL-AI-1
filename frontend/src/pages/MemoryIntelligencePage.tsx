import { useCallback, useEffect, useRef, useState } from "react";
import { Brain, CheckCircle2, Lock, RefreshCw, ShieldAlert } from "lucide-react";
import { EmptyState } from "@/components/common/EmptyState";
import { EvidenceCard } from "@/components/shared/EvidenceCard";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Select } from "@/components/ui/select";
import { useSentinelStore } from "@/hooks/useSentinelStore";
import { formatTimestamp, shortId } from "@/lib/utils";
import {
  createMemoryBankStatusController,
  createMemoryBankStatusState,
  expectedOrgBankId,
  getMemoryBankStatusPresentation,
  isBankStatusForOrganization,
} from "@/pages/memoryBankStatus";

function formatMemoryStatusLabel(status: string | null | undefined): string {
  if (!status) return "Not requested";
  switch (status) {
    case "success":
      return "Succeeded";
    case "unavailable":
      return "Unavailable";
    case "failed":
      return "Failed";
    case "skipped_disabled":
      return "Skipped (Disabled)";
    default:
      return status;
  }
}

export function MemoryIntelligencePage() {
  const {
    user,
    orgContextStatus,
    orgContextMessage,
    hindsightBankId,
    backendHealth,
    memoriesByIncident,
    memoryBankIdByIncident,
    liveMemoryByIncident,
    refreshIncidentMemories,
    getOrganizationMemoryStatus,
    incidents,
    incidentDetails,
    metrics,
    selectedIncidentId,
    setSelectedIncidentId,
    setActivePage,
  } = useSentinelStore();

  const [refreshingLive, setRefreshingLive] = useState(false);
  const [bankStatusState, setBankStatusState] = useState(() => createMemoryBankStatusState());
  const bankStatusControllerRef = useRef<ReturnType<typeof createMemoryBankStatusController> | null>(
    null,
  );

  const activeOrgId = user?.organizationId?.trim() ?? "";
  const expectedBankId = expectedOrgBankId(activeOrgId);

  const loadBankStatus = useCallback(async () => {
    const controller = bankStatusControllerRef.current;
    if (!controller) return;
    await controller.load(activeOrgId, orgContextStatus, getOrganizationMemoryStatus);
  }, [activeOrgId, getOrganizationMemoryStatus, orgContextStatus]);

  useEffect(() => {
    if (!bankStatusControllerRef.current) {
      bankStatusControllerRef.current = createMemoryBankStatusController(setBankStatusState);
    }
    const controller = bankStatusControllerRef.current;
    void controller.load(activeOrgId, orgContextStatus, getOrganizationMemoryStatus);
    return () => {
      controller.cancel();
    };
  }, [activeOrgId, getOrganizationMemoryStatus, orgContextStatus]);

  const visibleBankStatus = isBankStatusForOrganization(bankStatusState.status, activeOrgId)
    ? bankStatusState.status
    : null;
  const visibleBankStatusLoading =
    bankStatusState.activeOrgId === activeOrgId ? bankStatusState.loading : false;
  const visibleBankStatusError =
    bankStatusState.activeOrgId === activeOrgId ? bankStatusState.fetchError : null;

  const resolvedBankId =
    visibleBankStatus?.bank_id ||
    (hindsightBankId && hindsightBankId === expectedBankId ? hindsightBankId : "") ||
    expectedBankId ||
    memoryBankIdByIncident[selectedIncidentId] ||
    "";
  const bankId =
    resolvedBankId ||
    (orgContextStatus === "missing_membership"
      ? "Unavailable — no organization membership"
      : orgContextStatus === "lookup_error"
        ? "Unavailable — membership lookup failed"
        : "Unavailable (organization context not resolved)");
  const bankStatusView = getMemoryBankStatusPresentation({
    hasOrganization: orgContextStatus === "resolved" && Boolean(activeOrgId),
    loading: visibleBankStatusLoading,
    status: visibleBankStatus,
    fetchError: visibleBankStatusError,
    healthHindsightConfigured: backendHealth ? backendHealth.checks.hindsight_configured : null,
  });
  const allMemories = Object.entries(memoriesByIncident).flatMap(([incId, items]) =>
    items.map((item) => ({ ...item, incident_id: item.incident_id ?? incId })),
  );
  const loadedVerifiedRetained = allMemories.filter(
    (m) => m.operation === "retain" && m.verified,
  );
  const verifiedRetainedCount = metrics?.verified_memories_retained ?? loadedVerifiedRetained.length;
  const serviceByIncidentId = new Map(incidents.map((item) => [item.incident_id, item.service_name]));
  const seenFailedFixKeys = new Set<string>();
  const retainedFailedFixWarnings = allMemories.flatMap((m) =>
    (m.failed_fixes ?? []).map((fix) => {
      const key = `${m.incident_id ?? ""}::${fix.trim().toLowerCase()}`;
      seenFailedFixKeys.add(key);
      return {
        memoryId: m.hindsight_document_id ?? m.memory_reference_id,
        service: m.service_name ?? serviceByIncidentId.get(m.incident_id ?? "") ?? "unknown",
        fix,
        createdAt: m.created_at,
        sourceLabel: m.operation === "retain" ? "Retained in Hindsight" : "Memory Reference",
      };
    }),
  );
  const feedbackOnlyFailedFixWarnings = Object.entries(incidentDetails).flatMap(([incId, detail]) =>
    (detail.feedback_history ?? []).flatMap((fb) =>
      (fb.failed_fixes ?? []).flatMap((fix) => {
        const key = `${incId}::${fix.trim().toLowerCase()}`;
        if (seenFailedFixKeys.has(key)) return [];
        seenFailedFixKeys.add(key);
        return [
          {
            memoryId: fb.memory_reference_id ?? fb.feedback_id.slice(0, 8),
            service: detail.service_name,
            fix,
            createdAt: fb.created_at,
            sourceLabel:
              fb.retained_in_memory ?? fb.memory_retained
                ? "Persisted Feedback (Retained)"
                : "Persisted Feedback Only (Not Retained)",
          },
        ];
      }),
    ),
  );
  const failedFixWarnings = [...retainedFailedFixWarnings, ...feedbackOnlyFailedFixWarnings];
  const liveTrace = selectedIncidentId ? liveMemoryByIncident[selectedIncidentId] : undefined;

  const handleLiveRefresh = async () => {
    if (!selectedIncidentId || refreshingLive) return;
    setRefreshingLive(true);
    try {
      await refreshIncidentMemories(selectedIncidentId, true);
    } finally {
      setRefreshingLive(false);
    }
  };

  return (
    <div className="space-y-5">
      {orgContextStatus === "missing_membership" || orgContextStatus === "lookup_error" ? (
        <Alert
          variant="error"
          title={
            orgContextStatus === "missing_membership"
              ? "Organization Membership Required"
              : "Unable to Verify Organization Context"
          }
        >
          {orgContextMessage ??
            "No verified organization membership is attached to your account. Ask an administrator to add your user to organization_members before accessing Hindsight memory."}
        </Alert>
      ) : null}

      <Alert variant={bankStatusView.tone} title="Organization-Scoped Hindsight Memory Bank">
        <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
          <div className="space-y-1">
            <p>
              Memories are isolated per tenant under bank{" "}
              <code className="font-mono">{bankId}</code>. Hindsight bank status:{" "}
              <strong>{bankStatusView.label}</strong>.
            </p>
            <p className="text-xs opacity-90">
              {bankStatusView.detail}
              {visibleBankStatus?.checked_at
                ? ` Last checked: ${formatTimestamp(visibleBankStatus.checked_at)}.`
                : ""}{" "}
              Secrets, API tokens, and customer PII are redacted before Hindsight Retain, and
              unverified hypotheses are never stored as confirmed root causes.
            </p>
          </div>
          {orgContextStatus === "resolved" && activeOrgId ? (
            <Button
              size="sm"
              variant="outline"
              disabled={visibleBankStatusLoading}
              onClick={() => void loadBankStatus()}
              className="shrink-0"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${visibleBankStatusLoading ? "animate-spin" : ""}`}
                aria-hidden="true"
              />
              <span>{visibleBankStatusLoading ? "Checking..." : "Refresh status"}</span>
            </Button>
          ) : null}
        </div>
      </Alert>

      <div className="grid gap-4 sm:grid-cols-3">
        <Card className="border-[var(--border-subtle)] bg-[var(--bg-surface)]">
          <CardContent className="pt-5">
            <p className="text-xs text-secondary">Active Hindsight Bank ID</p>
            <p className="mt-2 truncate font-mono text-sm font-semibold text-accent">{bankId}</p>
            <p className="mt-1 flex items-center gap-1 text-[11px] text-secondary">
              <Lock
                className={`h-3 w-3 ${resolvedBankId ? "text-emerald-500" : "text-amber-500"}`}
                aria-hidden="true"
              />
              <span>
                {resolvedBankId
                  ? "Multi-tenant isolated"
                  : "Awaiting verified organization membership"}
              </span>
            </p>
          </CardContent>
        </Card>

        <Card className="border-[var(--border-subtle)] bg-[var(--bg-surface)]">
          <CardContent className="pt-5">
            <p className="text-xs text-secondary">Verified Retained Memories</p>
            <p className="mt-2 font-display text-2xl font-bold text-emerald-400">
              {verifiedRetainedCount}
            </p>
            <p className="mt-1 text-[11px] text-secondary">
              {metrics
                ? "Organization total (confirmed root causes & fixes)"
                : "Loaded incidents only (confirmed root causes & fixes)"}
            </p>
          </CardContent>
        </Card>

        <Card className="border-[var(--border-subtle)] bg-[var(--bg-surface)]">
          <CardContent className="pt-5">
            <p className="text-xs text-secondary">Failed Fix Warnings Captured</p>
            <p className="mt-2 font-display text-2xl font-bold text-amber-400">
              {failedFixWarnings.length}
            </p>
            <p className="mt-1 text-[11px] text-secondary">
              Ineffective mitigations flagged to avoid repeating
            </p>
          </CardContent>
        </Card>
      </div>

      {/* Live Hindsight RECALL / REFLECT Probe */}
      <Card className="border-[var(--border-subtle)] bg-[var(--bg-surface)]">
        <CardHeader className="flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
          <div className="flex-1 space-y-1.5">
            <CardTitle className="text-base">Live Hindsight Recall & Reflect Trace</CardTitle>
            <CardDescription>
              Queries `GET /api/v1/incidents/&#123;id&#125;/memories?refresh=true` against the active
              organization bank
            </CardDescription>
            <Select
              id="memory-incident-select"
              value={selectedIncidentId}
              onChange={(e) => setSelectedIncidentId(e.target.value)}
              aria-label="Select incident for live memory recall"
            >
              {incidents.map((item) => (
                <option key={item.incident_id} value={item.incident_id}>
                  [{item.status.toUpperCase()}] {item.service_name} — {item.title}
                </option>
              ))}
            </Select>
          </div>
          <Button
            size="sm"
            variant="teal"
            disabled={!selectedIncidentId || refreshingLive}
            onClick={() => void handleLiveRefresh()}
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{refreshingLive ? "Querying Hindsight..." : "Run Live Recall & Reflect"}</span>
          </Button>
        </CardHeader>
        {liveTrace ? (
          <CardContent className="space-y-3 border-t border-[var(--border-subtle)] pt-4">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <Badge
                variant={
                  liveTrace.live_recall_status === "success"
                    ? "emerald"
                    : liveTrace.live_recall_status
                      ? "amber"
                      : "neutral"
                }
              >
                RECALL: {formatMemoryStatusLabel(liveTrace.live_recall_status)}
              </Badge>
              <Badge
                variant={
                  liveTrace.live_reflect_status === "success"
                    ? "emerald"
                    : liveTrace.live_reflect_status
                      ? "amber"
                      : "neutral"
                }
              >
                REFLECT: {formatMemoryStatusLabel(liveTrace.live_reflect_status)}
              </Badge>
            </div>

            {liveTrace.warnings && liveTrace.warnings.length > 0 ? (
              <Alert variant="warning" title="Memory Operation Warnings">
                <ul className="list-disc space-y-0.5 pl-4">
                  {liveTrace.warnings.map((w, idx) => (
                    <li key={idx}>{w}</li>
                  ))}
                </ul>
              </Alert>
            ) : null}

            {liveTrace.live_reflect ? (
              <div className="rounded-lg border border-accent/35 bg-accent/10 p-3 text-xs text-primary">
                <p className="font-mono text-[10px] uppercase tracking-wider text-accent">
                  Hindsight Reflect Synthesis
                </p>
                <p className="mt-1">{liveTrace.live_reflect}</p>
              </div>
            ) : null}

            {liveTrace.live_recall && liveTrace.live_recall.length > 0 ? (
              <div className="space-y-2">
                {liveTrace.live_recall.map((rec) => (
                  <EvidenceCard key={rec.memory_id} memory={rec} />
                ))}
              </div>
            ) : liveTrace.live_recall_status === "success" ? (
              <p className="text-xs text-secondary">
                Live recall completed cleanly and returned 0 matching records for this incident.
              </p>
            ) : null}
          </CardContent>
        ) : null}
      </Card>

      <div className="grid gap-5 lg:grid-cols-12">
        <Card className="lg:col-span-7">
          <CardHeader className="flex-row items-center justify-between space-y-0">
            <div>
              <CardTitle>Memory Operations Audit Timeline</CardTitle>
              <CardDescription>
                Persisted retain, recall, and reflect references (distinguishing verified vs
                unverified records)
              </CardDescription>
            </div>
            <Button size="sm" variant="teal" onClick={() => setActivePage("feedback")}>
              Retain New Feedback
            </Button>
          </CardHeader>
          <CardContent className="space-y-3">
            {allMemories.length === 0 ? (
              <EmptyState
                icon={Brain}
                title="No memory reference records yet"
                description="Submit verified engineer feedback on an incident or run analysis with Memory ON."
              />
            ) : (
              allMemories.map((mem) => {
                const parentIncident = incidents.find((i) => i.incident_id === mem.incident_id);
                const isVerifiedRetain = mem.operation === "retain" && mem.verified;
                return (
                  <div
                    key={mem.memory_reference_id}
                    className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-secondary)] p-4"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <Badge variant={mem.operation === "retain" ? "indigo" : "neutral"}>
                          {mem.operation.toUpperCase()}
                        </Badge>
                        <Badge variant={mem.verified ? "emerald" : "amber"}>
                          {mem.verified ? "Verified" : "Unverified"}
                        </Badge>
                        <span className="font-mono text-xs text-accent">
                          {mem.hindsight_document_id ?? shortId(mem.memory_reference_id)}
                        </span>
                      </div>
                      <span className="font-mono text-[11px] text-secondary">
                        {formatTimestamp(mem.created_at)}
                      </span>
                    </div>

                    {parentIncident ? (
                      <p className="mt-2 text-xs font-semibold text-primary">
                        {parentIncident.service_name}: {parentIncident.title} (#
                        {shortId(parentIncident.incident_id)})
                      </p>
                    ) : null}

                    {mem.confirmed_root_cause && isVerifiedRetain ? (
                      <div className="mt-2 rounded border border-emerald-500/25 bg-emerald-500/10 p-2.5 text-xs text-emerald-800 dark:text-emerald-100">
                        <span className="font-semibold">Confirmed Root Cause:</span>{" "}
                        {mem.confirmed_root_cause}
                      </div>
                    ) : null}

                    <div className="mt-2 flex items-start gap-2 text-xs text-primary">
                      {isVerifiedRetain ? (
                        <CheckCircle2
                          className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-500"
                          aria-hidden="true"
                        />
                      ) : (
                        <Brain
                          className="mt-0.5 h-3.5 w-3.5 shrink-0 text-accent"
                          aria-hidden="true"
                        />
                      )}
                      <span>
                        <strong>
                          {isVerifiedRetain
                            ? "Verified Resolution:"
                            : mem.operation === "retain"
                              ? "Unverified Observation:"
                              : mem.operation === "reflect"
                                ? "Reflection Insight:"
                                : "Recall Summary:"}
                        </strong>{" "}
                        {mem.successful_fix ?? mem.summary ?? "No summary recorded."}
                      </span>
                    </div>

                    {mem.incident_id ? (
                      <div className="mt-3 flex justify-end">
                        <Button
                          size="sm"
                          variant="ghost"
                          onClick={() => {
                            setSelectedIncidentId(mem.incident_id!);
                            setActivePage("analysis");
                          }}
                        >
                          View Incident
                        </Button>
                      </div>
                    ) : null}
                  </div>
                );
              })
            )}
          </CardContent>
        </Card>

        <Card className="lg:col-span-5">
          <CardHeader>
            <CardTitle>Failed Remediation Registry</CardTitle>
            <CardDescription>
              Historical actions that failed to resolve incidents — surfaced to prevent wasted MTTR
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            {failedFixWarnings.length === 0 ? (
              <EmptyState
                icon={ShieldAlert}
                title="No failed fix warnings recorded"
                description="When engineers record failed remediation attempts in feedback, Hindsight retains them as anti-patterns."
              />
            ) : (
              failedFixWarnings.map((item, idx) => (
                <div
                  key={`${item.memoryId}-${idx}`}
                  className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-3.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <Badge variant="rose">FAILED FIX — AVOID</Badge>
                    <span className="font-mono text-[11px] text-rose-700 dark:text-rose-200">
                      {item.service}
                    </span>
                  </div>
                  <p className="mt-2 text-xs leading-relaxed text-rose-800 dark:text-rose-100">
                    {item.fix}
                  </p>
                  <p className="mt-2 font-mono text-[10px] text-rose-700/80 dark:text-rose-300/70">
                    {item.sourceLabel} · {item.memoryId} · {formatTimestamp(item.createdAt)}
                  </p>
                </div>
              ))
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
