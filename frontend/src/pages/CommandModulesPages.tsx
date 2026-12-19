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

export function LiveMonitoringPage() {
  const { incidents, dataOrigin, refreshDashboard, loadingData, setSelectedIncidentId, setActivePage } =
    useSentinelStore();

  return (
    <div className="space-y-5">
      <Alert variant="warning" title="WebSocket & Streaming Endpoint Pending Backend Integration">
        Live Monitoring currently polls REST endpoints (`/api/v1/incidents`, `/health`) via the
        active {dataOrigin === "live_backend" ? "Live Backend" : "Mock Demo Adapter"}. WebSocket
        push streams will connect automatically once implemented in <code>backend/</code>.
      </Alert>

      <Card variant="elevated">
        <CardHeader className="flex-row flex-wrap items-center justify-between gap-3 space-y-0">
          <div>
            <CardTitle className="flex items-center gap-2">
              <Radio className="h-4 w-4 text-accent" aria-hidden="true" />
              <span>Active Incident Stream</span>
            </CardTitle>
            <CardDescription>Monitor open, investigating, and resolved incidents across services</CardDescription>
          </div>
          <div className="flex items-center gap-3">
            <StatusIndicator
              tone={dataOrigin === "live_backend" ? "online" : "warning"}
              label={dataOrigin === "live_backend" ? "REST Poll Connected" : "Mock Stream Active"}
            />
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

  useEffect(() => {
    if (selectedIncidentId && !detail) {
      void loadIncidentDetail(selectedIncidentId);
    }
  }, [detail, loadIncidentDetail, selectedIncidentId]);

  return (
    <div className="space-y-5">
      <Card variant="holographic">
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <CardTitle className="flex items-center gap-2 text-base">
                <Bot className="h-4 w-4 text-accent" aria-hidden="true" />
                <span>SENTINEL AI Analyst Workbench</span>
              </CardTitle>
              <CardDescription>
                Structured incident diagnosis powered by Groq (`openai/gpt-oss-120b`) + Hindsight
                Recall & Reflect
              </CardDescription>
            </div>
            <Button size="sm" variant="glass" onClick={() => setActivePage("compare")}>
              Compare Memory ON/OFF
            </Button>
          </div>
        </CardHeader>
        <CardContent className="flex flex-col gap-4 sm:flex-row sm:items-end">
          <div className="flex-1 space-y-1.5">
            <label htmlFor="analyst-select" className="text-xs font-medium text-secondary">
              Select Incident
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
            onClick={() =>
              selectedIncidentId &&
              void runAnalysis(selectedIncidentId, buildAnalyzeIncidentPayload({ memoryEnabled: true }))
            }
          >
            <Sparkles className="h-4 w-4" aria-hidden="true" />
            <span>Synthesize Diagnosis</span>
          </Button>
        </CardContent>
      </Card>

      {analysis ? (
        <div className="grid gap-5 lg:grid-cols-2">
          <Card variant="glass">
            <CardHeader>
              <CardTitle>AI Diagnosis & Hypotheses</CardTitle>
              <CardDescription>Model: {analysis.model_used ?? "Groq structured triage"}</CardDescription>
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
