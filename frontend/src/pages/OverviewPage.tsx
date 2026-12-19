import { useMemo } from "react";
import {
  Activity,
  ArrowRight,
  Brain,
  CheckCircle2,
  FilePlus2,
  GitCompare,
  ShieldAlert,
} from "lucide-react";
import {
  Bar,
  BarChart,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { EmptyState } from "@/components/common/EmptyState";
import { SeverityBadge, StatusBadge } from "@/components/common/SeverityBadge";
import { AnimatedCounter } from "@/components/shared/AnimatedCounter";
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  ResponsiveTable,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui";
import { useSentinelStore } from "@/hooks/useSentinelStore";
import { formatTimestamp, shortId } from "@/lib/utils";
import type { Severity } from "@/types/api";

const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
};

const SEVERITY_CHART_COLORS: Record<Severity, string> = {
  critical: "#FF5964",
  high: "#F59E0B",
  medium: "#EAB308",
  low: "#7BA7F7",
};

export function OverviewPage() {
  const {
    incidents,
    metrics,
    memoriesByIncident,
    dataOrigin,
    setSelectedIncidentId,
    setActivePage,
  } = useSentinelStore();

  const openCount = useMemo(
    () => incidents.filter((item) => item.status !== "resolved").length,
    [incidents],
  );
  const criticalCount = useMemo(
    () => incidents.filter((item) => item.severity === "critical").length,
    [incidents],
  );
  const totalMemories =
    metrics?.verified_memories_retained ??
    Object.values(memoriesByIncident)
      .flat()
      .filter((m) => m.operation === "retain" && m.verified).length;

  const priorityQueue = useMemo(() => {
    return [...incidents]
      .sort((a, b) => {
        if (a.status === "resolved" && b.status !== "resolved") return 1;
        if (a.status !== "resolved" && b.status === "resolved") return -1;
        return SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
      })
      .slice(0, 6);
  }, [incidents]);

  const severityChartData = useMemo(() => {
    const breakdown = metrics?.severity_breakdown ?? {
      critical: incidents.filter((i) => i.severity === "critical").length,
      high: incidents.filter((i) => i.severity === "high").length,
      medium: incidents.filter((i) => i.severity === "medium").length,
      low: incidents.filter((i) => i.severity === "low").length,
    };
    return (["critical", "high", "medium", "low"] as Severity[]).map((sev) => ({
      name: sev.charAt(0).toUpperCase() + sev.slice(1),
      count: breakdown[sev] ?? 0,
      color: SEVERITY_CHART_COLORS[sev],
    }));
  }, [incidents, metrics]);

  const recentMemories = useMemo(
    () =>
      Object.values(memoriesByIncident)
        .flat()
        .filter((m) => m.operation === "retain" && m.verified)
        .slice(0, 3),
    [memoriesByIncident],
  );

  return (
    <div className="space-y-6">
      {/* Compact Horizontal KPI Strip */}
      <section aria-label="Operational summary" className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-5">
          <div className="flex items-center justify-between text-xs text-secondary">
            <span>Total Incidents</span>
            <Activity className="h-4 w-4 text-muted" aria-hidden="true" />
          </div>
          <p className="mt-2 font-display text-3xl font-semibold text-primary">
            <AnimatedCounter value={metrics?.total_incidents ?? incidents.length} />
          </p>
          <p className="mt-1 font-mono text-[11px] text-muted">
            {dataOrigin === "live_backend" ? "Live Telemetry" : "Local Mock Dataset"}
          </p>
        </div>

        <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-5">
          <div className="flex items-center justify-between text-xs text-secondary">
            <span>Open & Investigating</span>
            <ShieldAlert className="h-4 w-4 text-amber-400" aria-hidden="true" />
          </div>
          <p className="mt-2 font-display text-3xl font-semibold text-primary">
            <AnimatedCounter
              value={
                metrics
                  ? Math.max(0, metrics.total_incidents - metrics.resolved_incidents)
                  : openCount
              }
            />
          </p>
          <p className="mt-1 font-mono text-[11px] text-muted">
            {metrics
              ? "Active org triage queue"
              : `Loaded ${incidents.length} incident(s)`}
          </p>
        </div>

        <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-5">
          <div className="flex items-center justify-between text-xs text-secondary">
            <span>Critical Severity</span>
            <Badge variant="rose">P1</Badge>
          </div>
          <p className="mt-2 font-display text-3xl font-semibold text-rose-400">
            <AnimatedCounter value={metrics?.severity_breakdown.critical ?? criticalCount} />
          </p>
          <p className="mt-1 font-mono text-[11px] text-muted">
            {metrics
              ? "Org total (high-risk gate active)"
              : `Loaded ${incidents.length} incident(s)`}
          </p>
        </div>

        <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-5">
          <div className="flex items-center justify-between text-xs text-secondary">
            <span>Retained Memories</span>
            <Brain className="h-4 w-4 text-accent" aria-hidden="true" />
          </div>
          <p className="mt-2 font-display text-3xl font-semibold text-accent">
            <AnimatedCounter value={totalMemories} />
          </p>
          <p className="mt-1 font-mono text-[11px] text-muted">Verified Hindsight records</p>
        </div>
      </section>

      {/* Primary Focus: Priority Queue + Severity & Hindsight Intelligence */}
      <div className="grid gap-6 2xl:grid-cols-12">
        <Card className="border-[var(--border-subtle)] bg-[var(--bg-surface)] 2xl:col-span-8">
          <CardHeader className="flex-row flex-wrap items-center justify-between gap-3 space-y-0 border-b border-[var(--border-subtle)] pb-4">
            <div>
              <CardTitle className="font-display text-lg font-medium text-primary">
                Priority Incident Queue
              </CardTitle>
              <CardDescription className="text-xs text-secondary">
                Sorted by resolution status and severity for fast investigation triage
              </CardDescription>
            </div>
            <div className="flex items-center gap-2">
              <Button size="sm" variant="outline" onClick={() => setActivePage("history")}>
                All Incidents
              </Button>
              <Button size="sm" onClick={() => setActivePage("submit")}>
                <FilePlus2 className="h-3.5 w-3.5" aria-hidden="true" />
                <span>New Incident</span>
              </Button>
            </div>
          </CardHeader>

          <CardContent className="pt-4">
            {priorityQueue.length === 0 ? (
              <EmptyState
                icon={Activity}
                title="No incidents in queue"
                description="Submit a structured incident to start AI synthesis and Hindsight memory matching."
              />
            ) : (
              <ResponsiveTable>
                <TableHeader>
                  <TableRow>
                    <TableHead>Incident</TableHead>
                    <TableHead>Service</TableHead>
                    <TableHead>Severity</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead className="text-right">Action</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {priorityQueue.map((item) => (
                    <TableRow key={item.incident_id}>
                      <TableCell>
                        <div className="min-w-0 max-w-[230px] sm:max-w-[290px]">
                          <p className="truncate font-medium text-primary">{item.title}</p>
                          <p className="font-mono text-[11px] text-muted">
                            #{shortId(item.incident_id)} · {formatTimestamp(item.updated_at)}
                          </p>
                        </div>
                      </TableCell>
                      <TableCell className="font-mono text-xs text-secondary">
                        {item.service_name}
                      </TableCell>
                      <TableCell>
                        <SeverityBadge severity={item.severity} />
                      </TableCell>
                      <TableCell>
                        <StatusBadge status={item.status} />
                      </TableCell>
                      <TableCell className="text-right">
                        <div className="inline-flex items-center gap-1.5">
                          <Button
                            size="sm"
                            variant="outline"
                            onClick={() => {
                              setSelectedIncidentId(item.incident_id);
                              setActivePage("analysis");
                            }}
                          >
                            <span>Investigate</span>
                            <ArrowRight className="h-3 w-3" aria-hidden="true" />
                          </Button>
                          <Button
                            size="sm"
                            variant="ghost"
                            title="Compare Memory ON vs OFF"
                            onClick={() => {
                              setSelectedIncidentId(item.incident_id);
                              setActivePage("compare");
                            }}
                          >
                            <GitCompare className="h-3.5 w-3.5 text-accent" aria-hidden="true" />
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </ResponsiveTable>
            )}
          </CardContent>
        </Card>

        <div className="grid gap-6 lg:grid-cols-2 2xl:col-span-4 2xl:grid-cols-1">
          <Card className="border-[var(--border-subtle)] bg-[var(--bg-surface)]">
            <CardHeader className="pb-2">
              <CardTitle className="font-display text-base font-medium text-primary">
                Severity Distribution
              </CardTitle>
              <CardDescription className="text-xs text-secondary">
                Tracked count across current workspace
              </CardDescription>
            </CardHeader>
            <CardContent>
              <div className="h-[190px] w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={severityChartData} margin={{ top: 10, right: 10, left: -24, bottom: 0 }}>
                    <XAxis
                      dataKey="name"
                      tick={{ fill: "var(--text-secondary)", fontSize: 11 }}
                      axisLine={false}
                      tickLine={false}
                    />
                    <YAxis
                      allowDecimals={false}
                      tick={{ fill: "var(--text-muted)", fontSize: 11 }}
                      axisLine={false}
                      tickLine={false}
                    />
                    <Tooltip
                      cursor={{ fill: "rgba(255,255,255,0.04)" }}
                      contentStyle={{
                        background: "var(--bg-elevated)",
                        border: "1px solid var(--border-subtle)",
                        borderRadius: "8px",
                        fontSize: "12px",
                        color: "var(--text-primary)",
                      }}
                    />
                    <Bar dataKey="count" radius={[6, 6, 0, 0]} maxBarSize={36} isAnimationActive={false}>
                      {severityChartData.map((entry) => (
                        <Cell key={entry.name} fill={entry.color} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </CardContent>
          </Card>

          <Card className="border-[var(--border-subtle)] bg-[var(--bg-surface)]">
            <CardHeader className="flex-row items-center justify-between space-y-0 pb-3">
              <div>
                <CardTitle className="font-display text-base font-medium text-primary">
                  Recent Hindsight Memories
                </CardTitle>
                <CardDescription className="text-xs text-secondary">
                  Verified resolutions saved for reuse
                </CardDescription>
              </div>
              <Button size="sm" variant="ghost" onClick={() => setActivePage("memory")}>
                View all
              </Button>
            </CardHeader>
            <CardContent className="space-y-2.5">
              {recentMemories.length === 0 ? (
                <p className="text-xs text-secondary">
                  Submit verified feedback on resolved incidents to build persistent memory.
                </p>
              ) : (
                recentMemories.map((mem) => (
                  <div
                    key={mem.memory_reference_id}
                    className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-secondary)] p-3 text-xs"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-[11px] text-accent">
                        {mem.hindsight_document_id ?? mem.memory_reference_id.slice(0, 8)}
                      </span>
                      <span className="inline-flex items-center gap-1 font-mono text-[10px] text-emerald-500">
                        <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
                        Verified
                      </span>
                    </div>
                    <p className="mt-1 line-clamp-2 text-secondary">{mem.summary ?? "No summary recorded."}</p>
                  </div>
                ))
              )}
            </CardContent>
          </Card>
        </div>
      </div>
    </div>
  );
}
