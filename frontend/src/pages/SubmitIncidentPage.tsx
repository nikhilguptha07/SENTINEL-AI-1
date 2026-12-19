import { useRef, useState, type FormEvent } from "react";
import { FilePlus2, Sparkles, Wand2 } from "lucide-react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { useSentinelStore } from "@/hooks/useSentinelStore";
import { buildAnalyzeIncidentPayload } from "@/services/sentinelService";
import type { EnvironmentName, Severity } from "@/types/api";

export function SubmitIncidentPage() {
  const {
    createIncident,
    runAnalysis,
    setActivePage,
    actionLoading,
    orgContextStatus,
    orgContextMessage,
  } = useSentinelStore();
  const missingOrgMembership = orgContextStatus === "missing_membership";

  const [title, setTitle] = useState("");
  const [serviceName, setServiceName] = useState("");
  const [environment, setEnvironment] = useState<EnvironmentName>("production");
  const [severity, setSeverity] = useState<Severity>("high");
  const [description, setDescription] = useState("");
  const [errorLogs, setErrorLogs] = useState("");
  const [region, setRegion] = useState("ap-south-1");
  const [version, setVersion] = useState("v2.14.3");
  const [endpoint, setEndpoint] = useState("/api/payments/charge");
  const [autoAnalyze, setAutoAnalyze] = useState(true);
  const [useMemory, setUseMemory] = useState(true);
  const [validationError, setValidationError] = useState<string | null>(null);
  const submittingRef = useRef(false);
  const idempotencyKeyRef = useRef<{ fingerprint: string; key: string } | null>(null);

  const loadSyntheticDemo = () => {
    setValidationError(null);
    setTitle("Checkout requests timing out with HTTP 503 after v2.14.3 deploy");
    setServiceName("payment-service");
    setEnvironment("production");
    setSeverity("high");
    setDescription(
      "Post-deployment traffic sees intermittent HTTP 503 responses on payment capture with rising DB wait queue.",
    );
    setErrorLogs(
      "2026-12-16T05:21:10Z ERROR [payment-api-2] HikariPool-1 - Connection is not available, request timed out after 30000ms.\n2026-12-16T05:21:11Z ERROR [payment-api-2] Upstream checkout handler aborted with HTTP 503 (waiting_threads=38)",
    );
    setRegion("ap-south-1");
    setVersion("v2.14.3");
    setEndpoint("/api/payments/capture");
  };

  const handleSubmit = async (event: FormEvent) => {
    event.preventDefault();
    if (submittingRef.current || actionLoading) return;
    setValidationError(null);

    if (title.trim().length < 3 || title.trim().length > 200) {
      setValidationError("Incident title must be between 3 and 200 characters.");
      return;
    }
    if (serviceName.trim().length < 1 || serviceName.trim().length > 100) {
      setValidationError("Service name is required (1-100 characters).");
      return;
    }
    if (description.trim().length < 10 || description.trim().length > 5000) {
      setValidationError("Description must be between 10 and 5000 characters.");
      return;
    }
    if (errorLogs.trim().length < 1 || errorLogs.trim().length > 20000) {
      setValidationError("Error logs must be between 1 and 20000 characters.");
      return;
    }

    const requestPayload = {
      title: title.trim(),
      service_name: serviceName.trim(),
      environment,
      reported_severity: severity,
      description: description.trim(),
      error_logs: errorLogs.trim(),
      metadata: {
        region: region.trim() || "unknown",
        version: version.trim() || "unknown",
        endpoint: endpoint.trim() || "unknown",
      },
    };
    const fingerprint = JSON.stringify(requestPayload);
    if (!idempotencyKeyRef.current || idempotencyKeyRef.current.fingerprint !== fingerprint) {
      const generatedKey =
        typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
          ? `inc-${crypto.randomUUID()}`
          : `inc-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
      idempotencyKeyRef.current = { fingerprint, key: generatedKey };
    }

    submittingRef.current = true;
    try {
      const created = await createIncident(requestPayload, {
        idempotencyKey: idempotencyKeyRef.current.key,
      });

      if (!created) return;
      idempotencyKeyRef.current = null;

      if (autoAnalyze) {
        await runAnalysis(
          created.incident_id,
          buildAnalyzeIncidentPayload({
            memoryEnabled: useMemory,
          }),
        );
      }
      setActivePage("analysis");
    } finally {
      submittingRef.current = false;
    }
  };

  return (
    <div className="mx-auto max-w-4xl space-y-5">
      <Card>
        <CardHeader className="flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <CardTitle>Report Production or Staging Incident</CardTitle>
            <CardDescription>
              Validated against docs/API_CONTRACT.md (`POST /api/v1/incidents`). Redact secrets
              before pasting raw logs.
            </CardDescription>
          </div>
          <Button type="button" variant="teal" size="sm" onClick={loadSyntheticDemo}>
            <Wand2 className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Load Synthetic Payment 503 Demo</span>
          </Button>
        </CardHeader>

        <CardContent>
          <form onSubmit={(e) => void handleSubmit(e)} className="space-y-5">
            {missingOrgMembership ? (
              <Alert variant="error" title="Organization Membership Required">
                {orgContextMessage ??
                  "Your account is not assigned to an organization yet. Ask an administrator to add your user to organization_members before submitting incidents."}
              </Alert>
            ) : null}
            {validationError ? (
              <Alert variant="error" title="Validation Error">
                {validationError}
              </Alert>
            ) : null}

            <div className="grid gap-4 sm:grid-cols-2">
              <div className="space-y-1.5 sm:col-span-2">
                <label htmlFor="incident-title" className="text-xs font-medium text-secondary">
                  Incident Title *
                </label>
                <Input
                  id="incident-title"
                  placeholder="e.g., Payment service returning HTTP 503 on checkout"
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  required
                />
              </div>

              <div className="space-y-1.5">
                <label htmlFor="service-name" className="text-xs font-medium text-secondary">
                  Affected Service *
                </label>
                <Input
                  id="service-name"
                  placeholder="payment-service"
                  value={serviceName}
                  onChange={(e) => setServiceName(e.target.value)}
                  required
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div className="space-y-1.5">
                  <label htmlFor="env-select" className="text-xs font-medium text-secondary">
                    Environment
                  </label>
                  <Select
                    id="env-select"
                    value={environment}
                    onChange={(e) => setEnvironment(e.target.value as EnvironmentName)}
                  >
                    <option value="production">production</option>
                    <option value="staging">staging</option>
                    <option value="development">development</option>
                  </Select>
                </div>

                <div className="space-y-1.5">
                  <label htmlFor="severity-select" className="text-xs font-medium text-secondary">
                    Reported Severity
                  </label>
                  <Select
                    id="severity-select"
                    value={severity}
                    onChange={(e) => setSeverity(e.target.value as Severity)}
                  >
                    <option value="critical">critical</option>
                    <option value="high">high</option>
                    <option value="medium">medium</option>
                    <option value="low">low</option>
                  </Select>
                </div>
              </div>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="incident-description" className="text-xs font-medium text-secondary">
                Symptom Description *
              </label>
              <Textarea
                id="incident-description"
                rows={3}
                placeholder="Describe customer impact, latency anomalies, and recent deployments..."
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                required
              />
            </div>

            <div className="space-y-1.5">
              <label htmlFor="error-logs" className="text-xs font-medium text-secondary">
                Sanitized Error Logs *
              </label>
              <Textarea
                id="error-logs"
                rows={5}
                className="font-mono text-xs"
                placeholder="2026-12-16T05:21:10Z ERROR HikariPool-1 - Connection is not available..."
                value={errorLogs}
                onChange={(e) => setErrorLogs(e.target.value)}
                required
              />
            </div>

            <div className="grid gap-3 sm:grid-cols-3">
              <div className="space-y-1.5">
                <label htmlFor="meta-region" className="text-xs font-medium text-secondary">
                  Region
                </label>
                <Input
                  id="meta-region"
                  value={region}
                  onChange={(e) => setRegion(e.target.value)}
                />
              </div>
              <div className="space-y-1.5">
                <label htmlFor="meta-version" className="text-xs font-medium text-secondary">
                  Service Version
                </label>
                <Input
                  id="meta-version"
                  value={version}
                  onChange={(e) => setVersion(e.target.value)}
                />
              </div>
              <div className="space-y-1.5">
                <label htmlFor="meta-endpoint" className="text-xs font-medium text-secondary">
                  Affected Endpoint
                </label>
                <Input
                  id="meta-endpoint"
                  value={endpoint}
                  onChange={(e) => setEndpoint(e.target.value)}
                />
              </div>
            </div>

            <div className="flex flex-col gap-4 rounded-xl border border-[var(--border-subtle)] bg-canvas/70 p-4 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex items-center gap-3">
                <Switch
                  id="auto-analyze-switch"
                  checked={autoAnalyze}
                  onCheckedChange={setAutoAnalyze}
                  label="Automatically analyze after submission"
                />
                <div>
                  <p className="text-xs font-semibold text-primary">
                    Run AI Analysis Immediately
                  </p>
                  <p className="text-[11px] text-secondary">
                    Invokes `POST /api/v1/incidents/&#123;id&#125;/analyze` after creation
                  </p>
                </div>
              </div>

              {autoAnalyze ? (
                <div className="flex items-center gap-3">
                  <Switch
                    id="submit-memory-switch"
                    checked={useMemory}
                    onCheckedChange={setUseMemory}
                    label="Enable Hindsight Memory during analysis"
                  />
                  <span className="text-xs font-medium text-teal-700 dark:text-teal-300">
                    Hindsight Memory: {useMemory ? "ON" : "OFF"}
                  </span>
                </div>
              ) : null}
            </div>

            <div className="flex items-center justify-end gap-3">
              <Button type="button" variant="outline" onClick={() => setActivePage("overview")}>
                Cancel
              </Button>
              <Button type="submit" disabled={actionLoading || missingOrgMembership}>
                {autoAnalyze ? (
                  <Sparkles className="h-4 w-4" aria-hidden="true" />
                ) : (
                  <FilePlus2 className="h-4 w-4" aria-hidden="true" />
                )}
                <span>
                  {actionLoading
                    ? "Submitting..."
                    : autoAnalyze
                      ? "Submit & Analyze Incident"
                      : "Create Incident"}
                </span>
              </Button>
            </div>
          </form>
        </CardContent>
      </Card>
    </div>
  );
}
