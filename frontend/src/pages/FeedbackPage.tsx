import { useEffect, useRef, useState, type FormEvent } from "react";
import { CheckCircle2, MessageSquarePlus, Plus, Trash2 } from "lucide-react";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { useSentinelStore } from "@/hooks/useSentinelStore";
import { formatTimestamp } from "@/lib/utils";
import type { FeedbackOutcome, SubmitFeedbackResponse } from "@/types/api";

export function FeedbackPage() {
  const {
    incidents,
    incidentDetails,
    selectedIncidentId,
    setSelectedIncidentId,
    loadIncidentDetail,
    submitFeedback,
    actionLoading,
  } = useSentinelStore();

  const detail = incidentDetails[selectedIncidentId];

  useEffect(() => {
    if (selectedIncidentId && !detail) {
      void loadIncidentDetail(selectedIncidentId);
    }
  }, [detail, loadIncidentDetail, selectedIncidentId]);

  const [outcome, setOutcome] = useState<FeedbackOutcome>("resolved");
  const [confirmedRootCause, setConfirmedRootCause] = useState("");
  const [successfulFix, setSuccessfulFix] = useState("");
  const [failedFixInput, setFailedFixInput] = useState("");
  const [failedFixes, setFailedFixes] = useState<string[]>([]);
  const [helpful, setHelpful] = useState(true);
  const [engineerNotes, setEngineerNotes] = useState("");
  const [retainInMemory, setRetainInMemory] = useState(true);
  const [submittedResult, setSubmittedResult] = useState<{
    response: SubmitFeedbackResponse;
    requestedRetain: boolean;
  } | null>(null);
  const submittingRef = useRef(false);

  useEffect(() => {
    setOutcome("resolved");
    setConfirmedRootCause("");
    setSuccessfulFix("");
    setFailedFixInput("");
    setFailedFixes([]);
    setHelpful(true);
    setEngineerNotes("");
    setRetainInMemory(true);
    setSubmittedResult(null);
  }, [selectedIncidentId]);

  const addFailedFix = () => {
    const trimmed = failedFixInput.trim();
    if (!trimmed) return;
    setFailedFixes((prev) => [...prev, trimmed]);
    setFailedFixInput("");
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!selectedIncidentId || submittingRef.current || actionLoading) return;

    const requestedRetain = retainInMemory;
    const pendingFailedFix = failedFixInput.trim();
    const submittedFailedFixes =
      pendingFailedFix &&
      !failedFixes.some((item) => item.trim().toLowerCase() === pendingFailedFix.toLowerCase())
        ? [...failedFixes, pendingFailedFix]
        : failedFixes;

    submittingRef.current = true;
    try {
      const result = await submitFeedback(selectedIncidentId, {
        analysis_id: detail?.latest_analysis?.analysis_id,
        outcome,
        confirmed_root_cause: confirmedRootCause.trim() || undefined,
        successful_fix: successfulFix.trim() || undefined,
        failed_fixes: submittedFailedFixes,
        recommendation_helpful: helpful,
        engineer_notes: engineerNotes.trim() || undefined,
        retain_in_memory: requestedRetain,
      });

      if (result) {
        setSubmittedResult({ response: result, requestedRetain });
        setConfirmedRootCause("");
        setSuccessfulFix("");
        setFailedFixInput("");
        setFailedFixes([]);
        setEngineerNotes("");
      }
    } finally {
      submittingRef.current = false;
    }
  };

  return (
    <div className="grid gap-5 lg:grid-cols-12">
      <Card className="lg:col-span-7">
        <CardHeader>
          <CardTitle>Submit Verified Engineer Feedback</CardTitle>
          <CardDescription>
            Confirm actual root causes, successful resolutions, and failed remediation attempts so
            Hindsight Retain improves future incident diagnoses.
          </CardDescription>
        </CardHeader>

        <CardContent>
          <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4">
            {submittedResult ? (
              <Alert
                variant={
                  submittedResult.requestedRetain && !submittedResult.response.memory_retained
                    ? "warning"
                    : "success"
                }
                title={
                  submittedResult.requestedRetain && !submittedResult.response.memory_retained
                    ? "Feedback Saved — Hindsight Retention Failed"
                    : "Feedback Recorded"
                }
              >
                <div className="space-y-1.5">
                  <p>
                    Outcome <strong>{submittedResult.response.outcome}</strong> saved (`
                    {submittedResult.response.feedback_id.slice(0, 8)}`).{" "}
                    {submittedResult.response.memory_retained
                      ? `Retained in Hindsight as ${submittedResult.response.memory_reference_id ?? "documented reference"}.`
                      : submittedResult.requestedRetain
                        ? "Hindsight memory retention did NOT succeed; feedback is persisted in the database only."
                        : "Memory retention was disabled for this submission."}
                  </p>
                  {submittedResult.response.warnings.length > 0 ? (
                    <ul className="list-disc space-y-0.5 pl-4 text-xs">
                      {submittedResult.response.warnings.map((w, idx) => (
                        <li key={idx}>{w}</li>
                      ))}
                    </ul>
                  ) : null}
                </div>
              </Alert>
            ) : null}

            <div className="space-y-1.5">
              <label htmlFor="feedback-incident" className="text-xs font-medium text-secondary">
                Incident
              </label>
              <Select
                id="feedback-incident"
                value={selectedIncidentId}
                onChange={(e) => setSelectedIncidentId(e.target.value)}
              >
                {incidents.map((item) => (
                  <option key={item.incident_id} value={item.incident_id}>
                    [{item.status.toUpperCase()}] {item.service_name} — {item.title}
                  </option>
                ))}
              </Select>
            </div>

            <div className="grid gap-4 sm:grid-cols-2">
              <div className="space-y-1.5">
                <label htmlFor="feedback-outcome" className="text-xs font-medium text-secondary">
                  Resolution Outcome
                </label>
                <Select
                  id="feedback-outcome"
                  value={outcome}
                  onChange={(e) => setOutcome(e.target.value as FeedbackOutcome)}
                >
                  <option value="resolved">resolved</option>
                  <option value="partially_resolved">partially_resolved</option>
                  <option value="unresolved">unresolved</option>
                </Select>
              </div>

              <div className="flex items-center justify-between rounded-lg border border-[var(--border-subtle)] bg-canvas/70 px-3 py-2">
                <div>
                  <p className="text-xs font-medium text-primary">Helpful AI Analysis?</p>
                  <p className="text-[11px] text-secondary">Tracks recommendation quality</p>
                </div>
                <Switch
                  id="feedback-helpful"
                  checked={helpful}
                  onCheckedChange={setHelpful}
                  label="AI recommendation was helpful"
                />
              </div>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="confirmed-root-cause" className="text-xs font-medium text-secondary">
                Confirmed Root Cause (Verified by Engineer)
              </label>
              <Textarea
                id="confirmed-root-cause"
                rows={2}
                placeholder="e.g., PostgreSQL connection pool exhaustion caused by unclosed session in checkout retry path."
                value={confirmedRootCause}
                onChange={(e) => setConfirmedRootCause(e.target.value)}
              />
            </div>

            <div className="space-y-1.5">
              <label htmlFor="successful-fix" className="text-xs font-medium text-secondary">
                Successful Resolution Steps
              </label>
              <Textarea
                id="successful-fix"
                rows={2}
                placeholder="e.g., Released transaction context properly and raised pool max_size from 10 to 25."
                value={successfulFix}
                onChange={(e) => setSuccessfulFix(e.target.value)}
              />
            </div>

            <div className="space-y-2">
              <label htmlFor="failed-fix-input" className="text-xs font-medium text-secondary">
                Failed Fixes (Anti-Patterns to Remember & Avoid)
              </label>
              <div className="flex gap-2">
                <Input
                  id="failed-fix-input"
                  placeholder="e.g., Restarting pods only masked 503s for 4 minutes..."
                  value={failedFixInput}
                  onChange={(e) => setFailedFixInput(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") {
                      e.preventDefault();
                      addFailedFix();
                    }
                  }}
                />
                <Button type="button" variant="secondary" onClick={addFailedFix}>
                  <Plus className="h-4 w-4" aria-hidden="true" />
                  <span>Add</span>
                </Button>
              </div>
              {failedFixes.length > 0 ? (
                <ul className="space-y-1.5">
                  {failedFixes.map((fix, idx) => (
                    <li
                      key={idx}
                      className="flex items-center justify-between gap-2 rounded border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-xs text-rose-800 dark:text-rose-200"
                    >
                      <span>{fix}</span>
                      <button
                        type="button"
                        aria-label="Remove failed fix"
                        onClick={() =>
                          setFailedFixes((prev) => prev.filter((_, i) => i !== idx))
                        }
                        className="text-rose-700 hover:text-primary dark:text-rose-300"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </li>
                  ))}
                </ul>
              ) : null}
            </div>

            <div className="space-y-1.5">
              <label htmlFor="engineer-notes" className="text-xs font-medium text-secondary">
                Verification Notes
              </label>
              <Input
                id="engineer-notes"
                placeholder="e.g., Verified under load test; 503 rate dropped to 0%."
                value={engineerNotes}
                onChange={(e) => setEngineerNotes(e.target.value)}
              />
            </div>

            <div className="flex items-center justify-between rounded-xl border border-teal-500/30 bg-teal-500/5 p-3.5">
              <div>
                <p className="text-xs font-semibold text-teal-800 dark:text-teal-200">
                  Retain Verified Outcome in Hindsight Memory
                </p>
                <p className="text-[11px] text-secondary">
                  Stores redacted incident resolution in org-scoped Hindsight bank
                </p>
              </div>
              <Switch
                id="retain-memory-switch"
                checked={retainInMemory}
                onCheckedChange={setRetainInMemory}
                label="Retain outcome in Hindsight memory"
              />
            </div>

            {outcome === "resolved" && !confirmedRootCause.trim() && !successfulFix.trim() ? (
              <Alert variant="info" title="Epistemic Verification Notice">
                Without a confirmed root cause or successful fix description, this record will be
                stored as an <strong>unverified observation</strong> rather than a verified fix in
                Hindsight.
              </Alert>
            ) : null}

            <div className="flex justify-end">
              <Button type="submit" disabled={actionLoading || !selectedIncidentId}>
                <MessageSquarePlus className="h-4 w-4" aria-hidden="true" />
                <span>{actionLoading ? "Saving..." : "Submit Feedback & Learn"}</span>
              </Button>
            </div>
          </form>
        </CardContent>
      </Card>

      {/* Past Feedback History */}
      <Card className="lg:col-span-5">
        <CardHeader>
          <CardTitle>Feedback History for Selected Incident</CardTitle>
          <CardDescription>
            {detail ? `${detail.service_name} — ${detail.title}` : "Select an incident"}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          {!detail || detail.feedback_history.length === 0 ? (
            <p className="rounded-lg border border-dashed border-[var(--border-subtle)] p-6 text-center text-xs text-secondary">
              No engineer feedback has been recorded for this incident yet.
            </p>
          ) : (
            detail.feedback_history.map((fb) => (
              <div
                key={fb.feedback_id}
                className="space-y-2 rounded-lg border border-[var(--border-subtle)] bg-canvas/70 p-3.5 text-xs"
              >
                <div className="flex items-center justify-between gap-2">
                  <Badge variant={fb.outcome === "resolved" ? "teal" : "amber"}>
                    {fb.outcome.toUpperCase()}
                  </Badge>
                  <span className="font-mono text-[11px] text-secondary">
                    {formatTimestamp(fb.created_at)}
                  </span>
                </div>
                {fb.confirmed_root_cause ? (
                  <p className="text-primary">
                    <strong>Root Cause:</strong> {fb.confirmed_root_cause}
                  </p>
                ) : null}
                {fb.successful_fix ? (
                  <p className="flex items-start gap-1.5 text-emerald-700 dark:text-emerald-300">
                    <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    <span>{fb.successful_fix}</span>
                  </p>
                ) : null}
                {fb.failed_fixes.length > 0 ? (
                  <p className="text-rose-700 dark:text-rose-300">
                    <strong>Failed Fixes:</strong> {fb.failed_fixes.join("; ")}
                  </p>
                ) : null}
                {fb.retained_in_memory ?? fb.memory_retained ? (
                  <Badge variant="cyan">
                    Retained{fb.memory_reference_id ? `: ${fb.memory_reference_id}` : " in Hindsight"}
                  </Badge>
                ) : (
                  <Badge variant="neutral">Not Retained in Hindsight</Badge>
                )}
              </div>
            ))
          )}
        </CardContent>
      </Card>
    </div>
  );
}
