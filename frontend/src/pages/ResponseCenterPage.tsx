import { useEffect, useState } from "react";
import { CheckCircle2, Lock, ShieldAlert, ShieldCheck, XCircle } from "lucide-react";
import { EmptyState } from "@/components/common/EmptyState";
import { SeverityBadge } from "@/components/common/SeverityBadge";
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
  Dialog,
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
import { formatTimestamp } from "@/lib/utils";
import { soundEngine } from "@/services/soundEngine";

type ActionDecisionStatus =
  | "pending"
  | "preauthorized_simulated"
  | "approved_simulated"
  | "rejected";

interface ResponseAuditEntry {
  id: string;
  incidentId: string;
  step: number;
  action: string;
  tier: string;
  decision: ActionDecisionStatus;
  decidedAt: string;
}

export function ResponseCenterPage() {
  const {
    incidents,
    incidentDetails,
    selectedIncidentId,
    setSelectedIncidentId,
    loadIncidentDetail,
    runAnalysis,
    setActivePage,
    actionLoading,
  } = useSentinelStore();

  const detail = incidentDetails[selectedIncidentId];
  const analysis = detail?.latest_analysis ?? null;

  const [decisions, setDecisions] = useState<Record<string, ActionDecisionStatus>>({});
  const [auditLog, setAuditLog] = useState<ResponseAuditEntry[]>([]);
  const [confirmStep, setConfirmStep] = useState<{
    key: string;
    step: number;
    action: string;
  } | null>(null);
  const [recoveryVerified, setRecoveryVerified] = useState(false);

  useEffect(() => {
    if (selectedIncidentId && !detail) {
      void loadIncidentDetail(selectedIncidentId);
    }
  }, [detail, loadIncidentDetail, selectedIncidentId]);

  const recordDecision = (
    key: string,
    step: number,
    action: string,
    tier: string,
    decision: ActionDecisionStatus,
  ) => {
    setDecisions((prev) => ({ ...prev, [key]: decision }));
    setAuditLog((prev) => [
      {
        id: `aud-${Date.now()}-${step}`,
        incidentId: selectedIncidentId,
        step,
        action,
        tier,
        decision,
        decidedAt: new Date().toISOString(),
      },
      ...prev,
    ]);
    soundEngine.play(decision === "rejected" ? "authFailure" : "responseConfirm");
  };

  return (
    <div className="space-y-5">
      <Alert variant="info" title="Controlled Hybrid Incident Response (Frontend Policy Preview)">
        Low-risk read-only actions follow preauthorized rules; high-risk actions require explicit
        administrator approval. The browser never executes live infrastructure commands—real
        remediation execution must be enforced by authorized backend services.
      </Alert>

      <Card variant="elevated">
        <CardContent className="flex flex-col gap-4 pt-5 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex-1 space-y-1.5">
            <label htmlFor="response-incident-select" className="text-xs font-medium text-secondary">
              Target Incident
            </label>
            <Select
              id="response-incident-select"
              value={selectedIncidentId}
              onChange={(e) => {
                setSelectedIncidentId(e.target.value);
                setRecoveryVerified(false);
              }}
            >
              {incidents.map((item) => (
                <option key={item.incident_id} value={item.incident_id}>
                  [{item.severity.toUpperCase()}] {item.service_name} — {item.title}
                </option>
              ))}
            </Select>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            {detail ? (
              <SeverityBadge
                severity={detail.classified_severity ?? detail.reported_severity ?? "medium"}
              />
            ) : null}
            <Button
              size="sm"
              variant="outline"
              loading={actionLoading}
              onClick={() =>
                selectedIncidentId &&
                void runAnalysis(selectedIncidentId, buildAnalyzeIncidentPayload({ memoryEnabled: true }))
              }
            >
              Refresh AI Recommendations
            </Button>
            <Button size="sm" variant="secondary" onClick={() => setActivePage("feedback")}>
              Retain Verified Feedback
            </Button>
          </div>
        </CardContent>
      </Card>

      {!analysis ? (
        <EmptyState
          icon={ShieldCheck}
          title="No AI analysis recommendations available yet"
          description="Run AI Analysis on this incident to populate risk-classified response recommendations."
          action={
            <Button
              disabled={!selectedIncidentId}
              onClick={() =>
                selectedIncidentId &&
                void runAnalysis(selectedIncidentId, buildAnalyzeIncidentPayload({ memoryEnabled: true }))
              }
            >
              Run Analysis Now
            </Button>
          }
        />
      ) : (
        <div className="grid gap-5 lg:grid-cols-12">
          <Card variant="glass" className="lg:col-span-7">
            <CardHeader>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <CardTitle>Risk-Based Response Queue</CardTitle>
                  <CardDescription>
                    Distinguishes preauthorized safe read-only checks from admin-gated changes
                  </CardDescription>
                </div>
                <StatusIndicator
                  tone={recoveryVerified ? "online" : "warning"}
                  label={recoveryVerified ? "Recovery Verified (UI)" : "Triage Active"}
                />
              </div>
            </CardHeader>

            <CardContent className="space-y-3">
              {analysis.recommended_actions.map((step) => {
                const key = `${selectedIncidentId}-${step.step}`;
                const status = decisions[key] ?? "pending";
                const isLowRisk = step.risk_level === "safe_read_only";

                return (
                  <div
                    key={key}
                    className="rounded-xl border border-[var(--border-subtle)] bg-canvas/60 p-4"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-xs font-bold text-accent">
                          STEP 0{step.step}
                        </span>
                        <Badge variant={isLowRisk ? "teal" : "rose"}>
                          {isLowRisk ? "Preauthorized Low-Risk" : "High-Risk · Admin Approval"}
                        </Badge>
                        <Badge variant="neutral">{step.source}</Badge>
                      </div>

                      <Badge
                        variant={
                          status === "rejected"
                            ? "rose"
                            : status === "pending"
                              ? "amber"
                              : "emerald"
                        }
                      >
                        {status.replace(/_/g, " ").toUpperCase()}
                      </Badge>
                    </div>

                    <p className="mt-2.5 text-sm text-primary">{step.action}</p>

                    <div className="mt-3 flex flex-wrap items-center justify-end gap-2">
                      {isLowRisk ? (
                        <Button
                          size="sm"
                          variant="teal"
                          disabled={status !== "pending"}
                          onClick={() =>
                            recordDecision(
                              key,
                              step.step,
                              step.action,
                              "Preauthorized Read-Only",
                              "preauthorized_simulated",
                            )
                          }
                        >
                          <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                          <span>Run Safe Diagnostic (Simulated)</span>
                        </Button>
                      ) : (
                        <>
                          <Button
                            size="sm"
                            variant="danger"
                            disabled={status !== "pending"}
                            onClick={() =>
                              recordDecision(
                                key,
                                step.step,
                                step.action,
                                "Admin Approval Required",
                                "rejected",
                              )
                            }
                          >
                            <XCircle className="h-3.5 w-3.5" aria-hidden="true" />
                            <span>Reject</span>
                          </Button>
                          <Button
                            size="sm"
                            variant="primary"
                            disabled={status !== "pending"}
                            onClick={() =>
                              setConfirmStep({
                                key,
                                step: step.step,
                                action: step.action,
                              })
                            }
                          >
                            <Lock className="h-3.5 w-3.5" aria-hidden="true" />
                            <span>Admin Approve Action</span>
                          </Button>
                        </>
                      )}
                    </div>
                  </div>
                );
              })}

              <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-teal-500/30 bg-teal-500/10 p-3.5">
                <div className="text-xs">
                  <p className="font-semibold text-primary">Post-Response Recovery Verification</p>
                  <p className="text-secondary">
                    Mark recovery verified and log confirmed outcome into Hindsight Feedback.
                  </p>
                </div>
                <Button
                  size="sm"
                  variant="teal"
                  onClick={() => {
                    setRecoveryVerified(true);
                    soundEngine.play("responseConfirm");
                  }}
                >
                  <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{recoveryVerified ? "Verified" : "Verify Recovery"}</span>
                </Button>
              </div>
            </CardContent>
          </Card>

          <Card variant="glass" className="lg:col-span-5">
            <CardHeader>
              <CardTitle>Response Audit Trail</CardTitle>
              <CardDescription>Recorded operator approvals & rejections for this session</CardDescription>
            </CardHeader>
            <CardContent>
              {auditLog.length === 0 ? (
                <EmptyState
                  icon={ShieldAlert}
                  title="No response actions recorded yet"
                  description="Approve or run a recommended action on the left to record an audit entry."
                />
              ) : (
                <ResponsiveTable>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Step</TableHead>
                      <TableHead>Decision</TableHead>
                      <TableHead>Time</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {auditLog.map((entry) => (
                      <TableRow key={entry.id}>
                        <TableCell>
                          <p className="font-mono text-xs text-accent">Step 0{entry.step}</p>
                          <p className="line-clamp-2 text-[11px] text-secondary">{entry.action}</p>
                        </TableCell>
                        <TableCell>
                          <Badge variant={entry.decision === "rejected" ? "rose" : "teal"}>
                            {entry.decision}
                          </Badge>
                        </TableCell>
                        <TableCell className="font-mono text-[10px] text-secondary">
                          {formatTimestamp(entry.decidedAt)}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </ResponsiveTable>
              )}
            </CardContent>
          </Card>
        </div>
      )}

      <Dialog
        open={Boolean(confirmStep)}
        onClose={() => setConfirmStep(null)}
        variant="danger"
        title="Confirm Administrator Action Approval"
        description="High-risk actions require explicit administrator verification. No live infrastructure mutation runs from the browser; this records the policy decision."
        footer={
          <>
            <Button variant="outline" onClick={() => setConfirmStep(null)}>
              Cancel
            </Button>
            <Button
              variant="primary"
              onClick={() => {
                if (confirmStep) {
                  recordDecision(
                    confirmStep.key,
                    confirmStep.step,
                    confirmStep.action,
                    "Admin Approval Required",
                    "approved_simulated",
                  );
                }
                setConfirmStep(null);
              }}
            >
              Confirm Approval
            </Button>
          </>
        }
      >
        {confirmStep ? (
          <div className="rounded-xl border border-[var(--border-subtle)] bg-canvas/70 p-3 text-xs">
            <p className="font-mono text-accent">Step 0{confirmStep.step}</p>
            <p className="mt-1 text-primary">{confirmStep.action}</p>
          </div>
        ) : null}
      </Dialog>
    </div>
  );
}
