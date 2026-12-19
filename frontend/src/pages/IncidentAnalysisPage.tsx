import { useEffect, useRef } from "react";
import {
  Activity,
  Brain,
  CheckCircle2,
  GitCompare,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { EmptyState } from "@/components/common/EmptyState";
import { SeverityBadge, StatusBadge } from "@/components/common/SeverityBadge";
import { EvidenceCard } from "@/components/shared/EvidenceCard";
import { buildAnalyzeIncidentPayload } from "@/services/sentinelService";
import {
  Alert,
  Badge,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  Select,
} from "@/components/ui";
import { useSentinelStore } from "@/hooks/useSentinelStore";
import { formatConfidence, formatTimestamp, shortId } from "@/lib/utils";

export function IncidentAnalysisPage() {
  const {
    incidents,
    incidentDetails,
    selectedIncidentId,
    setSelectedIncidentId,
    loadIncidentDetail,
    runAnalysis,
    actionLoading,
    setActivePage,
  } = useSentinelStore();

  const detail = incidentDetails[selectedIncidentId];
  const analysis = detail?.latest_analysis ?? null;
  const submittingRef = useRef(false);

  useEffect(() => {
    if (selectedIncidentId && !detail) {
      void loadIncidentDetail(selectedIncidentId);
    }
  }, [detail, loadIncidentDetail, selectedIncidentId]);

  const triggerAnalysis = async (memoryEnabled: boolean) => {
    if (!selectedIncidentId || submittingRef.current || actionLoading) return;
    submittingRef.current = true;
    try {
      await runAnalysis(
        selectedIncidentId,
        buildAnalyzeIncidentPayload({
          memoryEnabled,
          includeReflect: memoryEnabled,
          maxRecalledMemories: 5,
        }),
      );
    } finally {
      submittingRef.current = false;
    }
  };

  return (
    <div className="space-y-5">
      {/* Control Bar */}
      <Card className="border-[var(--border-subtle)] bg-[var(--bg-surface)]">
        <CardContent className="flex flex-col gap-4 pt-5 lg:flex-row lg:items-end lg:justify-between">
          <div className="flex-1 space-y-1.5">
            <label htmlFor="analysis-incident-select" className="text-xs font-medium text-secondary">
              Target Incident
            </label>
            <Select
              id="analysis-incident-select"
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

          <div className="flex flex-wrap items-center gap-2">
            <Button
              size="sm"
              loading={actionLoading}
              disabled={!selectedIncidentId || actionLoading}
              onClick={() => void triggerAnalysis(true)}
            >
              <Sparkles className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Analyze with Hindsight ON</span>
            </Button>

            <Button
              size="sm"
              variant="outline"
              loading={actionLoading}
              disabled={!selectedIncidentId || actionLoading}
              onClick={() => void triggerAnalysis(false)}
            >
              <span>Run Stateless (OFF)</span>
            </Button>

            <Button size="sm" variant="outline" onClick={() => setActivePage("compare")}>
              <GitCompare className="h-3.5 w-3.5 text-accent" aria-hidden="true" />
              <span>Compare ON/OFF</span>
            </Button>
          </div>
        </CardContent>
      </Card>

      {!detail ? (
        <EmptyState
          icon={Activity}
          title="Select or submit an incident"
          description="Choose an active incident above to inspect context, run AI synthesis, and view Hindsight evidence."
        />
      ) : (
        <div className="grid gap-5 lg:grid-cols-12">
          {/* Column 1: Incident Context & Raw Telemetry */}
          <Card className="border-[var(--border-subtle)] bg-[var(--bg-surface)] lg:col-span-4">
            <CardHeader className="border-b border-[var(--border-subtle)] pb-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono text-xs text-muted">
                  #{shortId(detail.incident_id)}
                </span>
                <div className="flex items-center gap-1.5">
                  <SeverityBadge severity={detail.classified_severity ?? detail.reported_severity ?? "medium"} />
                  <StatusBadge status={detail.status} />
                </div>
              </div>
              <CardTitle className="mt-2 font-display text-lg font-medium text-primary">
                {detail.title}
              </CardTitle>
              <CardDescription className="font-mono text-xs text-secondary">
                {detail.service_name} · {detail.environment} · {formatTimestamp(detail.created_at)}
              </CardDescription>
            </CardHeader>

            <CardContent className="space-y-4 pt-4">
              <div className="space-y-1.5">
                <p className="text-xs font-medium text-secondary">Incident Summary</p>
                <p className="text-xs leading-relaxed text-primary">{detail.description}</p>
              </div>

              {detail.metadata && Object.keys(detail.metadata).length > 0 ? (
                <div className="space-y-1.5 border-t border-[var(--border-subtle)] pt-3">
                  <p className="text-xs font-medium text-secondary">Context Metadata</p>
                  <div className="grid grid-cols-2 gap-2 text-xs">
                    {Object.entries(detail.metadata).map(([k, v]) => (
                      <div
                        key={k}
                        className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-secondary)] px-2.5 py-1.5"
                      >
                        <p className="font-mono text-[10px] text-muted">{k}</p>
                        <p className="truncate font-mono text-xs text-primary">
                          {typeof v === "object" && v !== null ? JSON.stringify(v) : String(v ?? "—")}
                        </p>
                      </div>
                    ))}
                  </div>
                </div>
              ) : null}

              <div className="space-y-1.5 border-t border-[var(--border-subtle)] pt-3">
                <p className="text-xs font-medium text-secondary">Observed Error Stream</p>
                <pre className="max-h-56 overflow-auto rounded-lg border border-[var(--border-subtle)] bg-[#0E1014] p-3 font-mono text-[11px] leading-relaxed text-[#D0D5DF]">
                  {detail.error_logs}
                </pre>
              </div>
            </CardContent>
          </Card>

          {/* Column 2: AI Diagnosis Hypotheses & Controlled Response Queue */}
          <Card className="border-[var(--border-subtle)] bg-[var(--bg-surface)] lg:col-span-4">
            <CardHeader className="border-b border-[var(--border-subtle)] pb-4">
              <div className="flex items-center justify-between gap-2">
                <CardTitle className="font-display text-base font-medium text-primary">
                  Synthesis & Response Actions
                </CardTitle>
                {analysis ? (
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Badge
                      variant={
                        analysis.analysis_status === "failed"
                          ? "rose"
                          : analysis.analysis_status === "degraded_no_memory"
                            ? "amber"
                            : "emerald"
                      }
                    >
                      {analysis.analysis_status === "failed"
                        ? "Failed"
                        : analysis.analysis_status === "degraded_no_memory"
                          ? "Degraded (No Memory)"
                          : "Completed"}
                    </Badge>
                    <Badge variant={analysis.memory_enabled ? "indigo" : "neutral"}>
                      {analysis.memory_enabled ? "Memory ON" : "Memory OFF"}
                    </Badge>
                  </div>
                ) : null}
              </div>
              <CardDescription className="text-xs text-secondary">
                AI hypotheses stay labeled until verified by an engineer
                {analysis?.analysis_status && analysis.analysis_status !== "failed" && analysis.model_used
                  ? ` · Model: ${analysis.model_used}`
                  : ""}
              </CardDescription>
            </CardHeader>

            <CardContent className="space-y-4 pt-4">
              {!analysis ? (
                <EmptyState
                  icon={Sparkles}
                  title="Analysis not run yet"
                  description="Run analysis above to generate root-cause hypotheses and risk-tiered actions."
                />
              ) : (
                <>
                  {analysis.analysis_status === "failed" ? (
                    <Alert variant="error" title="AI Analysis Unavailable">
                      Automated Groq synthesis could not complete. Only deterministic log
                      signatures were extracted — no root-cause hypotheses were fabricated.
                    </Alert>
                  ) : analysis.analysis_status === "degraded_no_memory" ? (
                    <Alert variant="warning" title="Degraded Mode — Hindsight Memory Unavailable">
                      Analysis ran without Hindsight recall/reflect because memory was unavailable.
                    </Alert>
                  ) : null}

                  {analysis.warnings.length > 0 ? (
                    <Alert variant="warning" title="Analysis Warnings">
                      <ul className="list-disc space-y-1 pl-4">
                        {analysis.warnings.map((warning, idx) => (
                          <li key={idx}>{warning}</li>
                        ))}
                      </ul>
                    </Alert>
                  ) : null}

                  <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-secondary)] p-3.5 text-xs leading-relaxed text-primary">
                    {analysis.summary}
                  </div>

                  <div className="space-y-2.5">
                    <p className="text-xs font-medium text-secondary">Root-Cause Hypotheses</p>
                    {analysis.root_cause_hypotheses.length === 0 ? (
                      <p className="rounded-lg border border-dashed border-[var(--border-subtle)] p-3 text-xs text-secondary">
                        No root-cause hypotheses generated for this run.
                      </p>
                    ) : (
                      analysis.root_cause_hypotheses.map((hyp, idx) => (
                        <div
                          key={idx}
                          className="space-y-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-secondary)] p-3 text-xs"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <Badge variant={hyp.is_verified ? "emerald" : "amber"}>
                              {hyp.is_verified ? "Verified Precedent" : "Unverified Hypothesis"}
                            </Badge>
                            <span className="font-mono text-[11px] text-secondary">
                              Confidence {formatConfidence(hyp.confidence)}
                            </span>
                          </div>
                          <p className="font-medium text-primary">{hyp.hypothesis}</p>
                          <p className="text-secondary">{hyp.rationale}</p>
                        </div>
                      ))
                    )}
                  </div>

                  <div className="space-y-2.5 border-t border-[var(--border-subtle)] pt-3">
                    <div className="flex items-center justify-between">
                      <p className="text-xs font-medium text-secondary">Recommended Actions</p>
                      <Button size="sm" variant="ghost" onClick={() => setActivePage("response")}>
                        <ShieldCheck className="h-3.5 w-3.5 text-accent" aria-hidden="true" />
                        <span>Response Queue</span>
                      </Button>
                    </div>
                    {analysis.recommended_actions.length === 0 ? (
                      <p className="rounded-lg border border-dashed border-[var(--border-subtle)] p-3 text-xs text-secondary">
                        No recommended actions available for this run.
                      </p>
                    ) : (
                      analysis.recommended_actions.map((step) => (
                        <div
                          key={step.step}
                          className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-secondary)] p-3 text-xs"
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="font-mono text-[11px] text-muted">Step {step.step}</span>
                            <div className="flex items-center gap-1.5">
                              <Badge variant="neutral">
                                {step.source === "hindsight_verified_history"
                                  ? "Hindsight History"
                                  : "Groq Reasoning"}
                              </Badge>
                              <Badge
                                variant={step.risk_level === "safe_read_only" ? "cyan" : "amber"}
                              >
                                {step.risk_level === "safe_read_only"
                                  ? "Safe Read-Only"
                                  : "Approval Required"}
                              </Badge>
                            </div>
                          </div>
                          <p className="mt-1.5 font-medium text-primary">{step.action}</p>
                        </div>
                      ))
                    )}
                  </div>
                </>
              )}
            </CardContent>
          </Card>

          {/* Column 3: Hindsight Recalled Evidence & Warnings */}
          <Card className="border-[var(--border-subtle)] bg-[var(--bg-surface)] lg:col-span-4">
            <CardHeader className="border-b border-[var(--border-subtle)] pb-4">
              <div className="flex items-center justify-between gap-2">
                <CardTitle className="flex items-center gap-2 font-display text-base font-medium text-primary">
                  <Brain className="h-4 w-4 text-accent" aria-hidden="true" />
                  <span>Hindsight Evidence</span>
                </CardTitle>
                <Button size="sm" variant="outline" onClick={() => setActivePage("feedback")}>
                  <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Verify & Retain</span>
                </Button>
              </div>
              <CardDescription className="text-xs text-secondary">
                Strict precedent citations retrieved from Hindsight Cloud
              </CardDescription>
            </CardHeader>

            <CardContent className="space-y-3 pt-4">
              {!analysis ? (
                <p className="text-xs text-secondary">Run incident analysis to populate evidence citations.</p>
              ) : !analysis.memory_enabled ? (
                <Alert variant="warning" title="Hindsight Bypassed (memory_enabled = false)">
                  Zero historical incidents were retrieved or fabricated during this stateless run.
                  Enable Hindsight Memory ON above to pull verified precedents.
                </Alert>
              ) : analysis.recalled_memories.length === 0 ? (
                <Alert variant="info" title="0 Historical Matches Returned">
                  Hindsight scanned the organization bank and found no prior matching incident yet.
                </Alert>
              ) : (
                analysis.recalled_memories.map((mem) => (
                  <EvidenceCard key={mem.memory_id} memory={mem} />
                ))
              )}

              {analysis && analysis.evidence_references.length > 0 ? (
                <div className="space-y-2 border-t border-[var(--border-subtle)] pt-3">
                  <p className="text-xs font-medium text-secondary">
                    Evidence Citations ({analysis.evidence_references.length})
                  </p>
                  {analysis.evidence_references.map((ref, idx) => (
                    <div
                      key={`${ref.reference_id}-${idx}`}
                      className="space-y-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-secondary)] p-2.5 text-[11px]"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <Badge variant="neutral">{ref.type}</Badge>
                        <span className="font-mono text-[10px] text-muted">
                          {ref.reference_id}
                        </span>
                      </div>
                      <p className="text-secondary">{ref.excerpt}</p>
                    </div>
                  ))}
                </div>
              ) : null}
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  );
}
