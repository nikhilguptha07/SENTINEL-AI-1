import { useState } from "react";
import { CheckCircle2, GitCompare, ShieldAlert, Sparkles } from "lucide-react";
import { EmptyState } from "@/components/common/EmptyState";
import { EvidenceCard } from "@/components/shared/EvidenceCard";
import { MemoryGraph } from "@/components/shared/MemoryGraph";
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
  Switch,
} from "@/components/ui";
import { useSentinelStore } from "@/hooks/useSentinelStore";
import { formatConfidence } from "@/lib/utils";

export function MemoryComparisonPage() {
  const {
    incidents,
    selectedIncidentId,
    setSelectedIncidentId,
    lastComparison,
    runComparison,
    actionLoading,
  } = useSentinelStore();

  const [includeReflect, setIncludeReflect] = useState(true);

  const comparison =
    lastComparison && lastComparison.incident_id === selectedIncidentId ? lastComparison : null;

  return (
    <div className="space-y-5">
      {/* Control Header */}
      <Card className="border-[var(--border-subtle)] bg-[var(--bg-surface)]">
        <CardContent className="flex flex-col gap-4 pt-5 lg:flex-row lg:items-end lg:justify-between">
          <div className="flex-1 space-y-1.5">
            <label htmlFor="compare-incident-select" className="text-xs font-medium text-secondary">
              Select Incident for Side-by-Side Comparison
            </label>
            <Select
              id="compare-incident-select"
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

          <div className="flex flex-wrap items-center gap-4">
            <Switch
              id="compare-reflect-switch"
              checked={includeReflect}
              onCheckedChange={setIncludeReflect}
              label="Include Hindsight Reflect synthesis"
            />

            <Button
              loading={actionLoading}
              disabled={!selectedIncidentId}
              onClick={() => selectedIncidentId && void runComparison(selectedIncidentId, includeReflect)}
            >
              <GitCompare className="h-4 w-4" aria-hidden="true" />
              <span>Run ON vs OFF Comparison</span>
            </Button>
          </div>
        </CardContent>
      </Card>

      {!comparison ? (
        <EmptyState
          icon={GitCompare}
          title="Run side-by-side Hindsight comparison"
          description="Execute stateless (`memory_enabled = false`) and memory-grounded (`memory_enabled = true`) runs side by side to observe real citation differences."
          action={
            <Button
              loading={actionLoading}
              disabled={!selectedIncidentId}
              onClick={() => selectedIncidentId && void runComparison(selectedIncidentId, includeReflect)}
            >
              <Sparkles className="h-4 w-4" aria-hidden="true" />
              <span>Compare Now</span>
            </Button>
          }
        />
      ) : (
        <>
          {/* Observable Metrics Delta Strip */}
          <div className="grid gap-4 sm:grid-cols-3">
            <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
              <p className="text-xs text-secondary">Recalled Precedent Matches</p>
              <p className="mt-1.5 font-display text-2xl font-semibold text-accent">
                {comparison.with_memory.analysis_status === "failed" ||
                comparison.with_memory.analysis_status === "degraded_no_memory"
                  ? "N/A"
                  : comparison.observable_differences.recalled_memory_count}
              </p>
              <p className="mt-0.5 font-mono text-[11px] text-muted">
                {comparison.with_memory.analysis_status === "failed"
                  ? "Memory-enabled analysis failed"
                  : comparison.with_memory.analysis_status === "degraded_no_memory"
                    ? "Hindsight memory unavailable"
                    : "Retrieved vs 0 in Memory OFF"}
              </p>
            </div>
            <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
              <p className="text-xs text-secondary">Cited Evidence References</p>
              <p className="mt-1.5 font-display text-2xl font-semibold text-primary">
                {comparison.observable_differences.evidence_reference_count}
              </p>
              <p className="mt-0.5 font-mono text-[11px] text-muted">Inspectable memory provenance</p>
            </div>
            <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4">
              <p className="text-xs text-secondary">Hindsight Reflect Synthesis</p>
              <p className="mt-1.5 font-display text-2xl font-semibold text-emerald-400">
                {comparison.with_memory.analysis_status === "failed"
                  ? "Failed"
                  : comparison.with_memory.analysis_status === "degraded_no_memory"
                    ? "Unavailable"
                    : comparison.observable_differences.had_reflection_insight
                      ? "Active"
                      : "Recall Only"}
              </p>
              <p className="mt-0.5 font-mono text-[11px] text-muted">Cross-incident pattern extraction</p>
            </div>
          </div>

          {/* Twin Side-by-Side Comparison Panels */}
          <div className="grid gap-6 lg:grid-cols-2">
            {/* Stateless Left */}
            <Card className="border-[var(--border-subtle)] bg-[var(--bg-surface)]">
              <CardHeader className="border-b border-[var(--border-subtle)] pb-4">
                <div className="flex items-center justify-between gap-2">
                  <CardTitle className="font-display text-base font-medium text-primary">
                    Without Hindsight Memory
                  </CardTitle>
                  <div className="flex items-center gap-1.5">
                    {comparison.without_memory.analysis_status === "failed" ? (
                      <Badge variant="rose">FAILED</Badge>
                    ) : null}
                    <Badge variant="neutral">memory_enabled = false</Badge>
                  </div>
                </div>
                <CardDescription className="text-xs text-secondary">
                  Pure single-incident diagnosis without retained resolutions or failed-fix alerts
                </CardDescription>
              </CardHeader>

              <CardContent className="space-y-4 pt-4">
                <MemoryGraph
                  memoryEnabled={false}
                  incidentId={comparison.incident_id}
                  recalledMemories={[]}
                  hasReflection={false}
                />

                <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-secondary)] p-3.5 text-xs leading-relaxed text-primary">
                  {comparison.without_memory.summary}
                </div>

                {comparison.without_memory.analysis_status === "failed" ? (
                  <Alert variant="error" title="Stateless AI Analysis Failed">
                    Automated analysis could not complete for this run. No root-cause hypotheses or
                    remediation steps were generated.
                  </Alert>
                ) : (
                  <Alert variant="warning" title="0 Historical Records Retrieved">
                    Stateless analysis produces plausible guesses without visibility into previous
                    failed remediation attempts on this service.
                  </Alert>
                )}

                {comparison.without_memory.root_cause_hypotheses.length > 0 ? (
                  <div className="space-y-2">
                    <p className="text-xs font-medium text-secondary">Hypotheses</p>
                    {comparison.without_memory.root_cause_hypotheses.map((hyp, idx) => (
                      <div
                        key={idx}
                        className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-secondary)] p-3 text-xs"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <Badge variant="amber">Unverified Guess</Badge>
                          <span className="font-mono text-[11px] text-muted">
                            {formatConfidence(hyp.confidence)}
                          </span>
                        </div>
                        <p className="mt-1.5 font-medium text-primary">{hyp.hypothesis}</p>
                      </div>
                    ))}
                  </div>
                ) : null}

                {comparison.without_memory.recommended_actions.length > 0 ? (
                  <div className="space-y-2">
                    <p className="text-xs font-medium text-secondary">Recommended Actions</p>
                    {comparison.without_memory.recommended_actions.map((action) => (
                      <div
                        key={action.step}
                        className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-secondary)] p-3 text-xs"
                      >
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Badge
                            variant={
                              action.risk_level === "requires_engineer_approval"
                                ? "rose"
                                : "teal"
                            }
                          >
                            {action.risk_level === "requires_engineer_approval"
                              ? "Approval Required"
                              : "Safe Read-Only"}
                          </Badge>
                          <Badge variant="neutral">{action.source}</Badge>
                        </div>
                        <p className="mt-1.5 text-primary">
                          <strong>Step {action.step}:</strong> {action.action}
                        </p>
                      </div>
                    ))}
                  </div>
                ) : null}

                {comparison.without_memory.warnings.length > 0 ? (
                  <div className="space-y-1.5 rounded-lg border border-amber-500/35 bg-amber-500/10 p-3 text-xs text-amber-800 dark:text-amber-200">
                    <p className="flex items-center gap-1.5 font-semibold">
                      <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>Telemetry Notices</span>
                    </p>
                    {comparison.without_memory.warnings.map((w, idx) => (
                      <p key={idx}>{w}</p>
                    ))}
                  </div>
                ) : null}
              </CardContent>
            </Card>

            {/* Memory-Informed Right */}
            <Card className="border-accent/40 bg-[var(--bg-surface)]">
              <CardHeader className="border-b border-[var(--border-subtle)] pb-4">
                <div className="flex items-center justify-between gap-2">
                  <CardTitle className="font-display text-base font-medium text-primary">
                    With Hindsight Persistent Memory
                  </CardTitle>
                  <div className="flex items-center gap-1.5">
                    {comparison.with_memory.analysis_status === "failed" ? (
                      <Badge variant="rose">FAILED</Badge>
                    ) : comparison.with_memory.analysis_status === "degraded_no_memory" ? (
                      <Badge variant="amber">DEGRADED</Badge>
                    ) : null}
                    <Badge variant="indigo">memory_enabled = true</Badge>
                  </div>
                </div>
                <CardDescription className="text-xs text-secondary">
                  Grounded in organization-scoped historical outcomes, citations, and anti-patterns
                </CardDescription>
              </CardHeader>

              <CardContent className="space-y-4 pt-4">
                <MemoryGraph
                  memoryEnabled={comparison.with_memory.analysis_status === "completed"}
                  incidentId={comparison.incident_id}
                  recalledMemories={comparison.with_memory.recalled_memories}
                  hasReflection={comparison.observable_differences.had_reflection_insight}
                />

                <div className="rounded-lg border border-accent/30 bg-[var(--bg-secondary)] p-3.5 text-xs leading-relaxed text-primary">
                  {comparison.with_memory.summary}
                </div>

                {comparison.with_memory.analysis_status === "failed" ? (
                  <Alert variant="error" title="Memory-Enabled AI Analysis Failed">
                    Automated analysis could not complete; Hindsight recall results cannot be
                    interpreted as a completed comparison.
                  </Alert>
                ) : comparison.with_memory.analysis_status === "degraded_no_memory" ? (
                  <Alert variant="warning" title="Hindsight Memory Unavailable (Degraded Mode)">
                    Hindsight did NOT execute successfully for this run. Recommendations below were
                    generated without historical memory evidence.
                  </Alert>
                ) : comparison.with_memory.recalled_memories.length > 0 ? (
                  <div className="space-y-2.5">
                    <p className="flex items-center gap-1.5 text-xs font-medium text-secondary">
                      <CheckCircle2 className="h-3.5 w-3.5 text-emerald-500" aria-hidden="true" />
                      <span>Cited Historical Precedents</span>
                    </p>
                    {comparison.with_memory.recalled_memories.map((mem) => (
                      <EvidenceCard key={mem.memory_id} memory={mem} />
                    ))}
                  </div>
                ) : (
                  <Alert variant="info" title="0 Prior Matches in Bank">
                    Hindsight Memory executed cleanly, and no matching precedent existed yet for this
                    signature.
                  </Alert>
                )}

                {comparison.with_memory.recommended_actions.length > 0 ? (
                  <div className="space-y-2">
                    <p className="text-xs font-medium text-secondary">Recommended Actions</p>
                    {comparison.with_memory.recommended_actions.map((action) => (
                      <div
                        key={action.step}
                        className="rounded-lg border border-accent/25 bg-[var(--bg-secondary)] p-3 text-xs"
                      >
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Badge
                            variant={
                              action.risk_level === "requires_engineer_approval"
                                ? "rose"
                                : "teal"
                            }
                          >
                            {action.risk_level === "requires_engineer_approval"
                              ? "Approval Required"
                              : "Safe Read-Only"}
                          </Badge>
                          <Badge variant="indigo">{action.source}</Badge>
                        </div>
                        <p className="mt-1.5 text-primary">
                          <strong>Step {action.step}:</strong> {action.action}
                        </p>
                      </div>
                    ))}
                  </div>
                ) : null}

                {comparison.with_memory.warnings.length > 0 ? (
                  <div className="space-y-1.5 rounded-lg border border-amber-500/35 bg-amber-500/10 p-3 text-xs text-amber-800 dark:text-amber-200">
                    <p className="flex items-center gap-1.5 font-semibold">
                      <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>Telemetry Notices</span>
                    </p>
                    {comparison.with_memory.warnings.map((w, idx) => (
                      <p key={idx}>{w}</p>
                    ))}
                  </div>
                ) : null}
              </CardContent>
            </Card>
          </div>
        </>
      )}
    </div>
  );
}
