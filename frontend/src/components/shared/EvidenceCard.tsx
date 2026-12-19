import { CheckCircle2, ShieldAlert } from "lucide-react";
import { Badge } from "@/components/ui";
import { formatConfidence, formatTimestamp, shortId } from "@/lib/utils";
import type { RecalledMemory } from "@/types/api";

export function EvidenceCard({ memory }: { memory: RecalledMemory }) {
  return (
    <div className="space-y-2.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="font-mono text-indigo-700 dark:text-indigo-300">
          {memory.memory_id}
          {memory.incident_ref ? ` · Incident #${shortId(memory.incident_ref)}` : ""}
        </span>
        <div className="flex items-center gap-2">
          <Badge variant={memory.verified ? "emerald" : "neutral"}>
            {memory.verified ? "Verified Outcome" : "Unverified"}
          </Badge>
          {memory.relevance_score != null ? (
            <Badge variant="glass">Relevance {formatConfidence(memory.relevance_score)}</Badge>
          ) : null}
        </div>
      </div>

      <p className="text-primary">{memory.summary}</p>

      {memory.successful_fix ? (
        <p className="flex items-start gap-1.5 text-emerald-700 dark:text-emerald-200">
          <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span>
            <strong>Successful Resolution:</strong> {memory.successful_fix}
          </span>
        </p>
      ) : null}

      {memory.failed_fixes && memory.failed_fixes.length > 0 ? (
        <p className="flex items-start gap-1.5 rounded-lg border border-amber-500/35 bg-amber-500/10 p-2 text-amber-800 dark:text-amber-200">
          <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span>
            <strong>Failed Fix Warning:</strong> {memory.failed_fixes[0]}
          </span>
        </p>
      ) : null}

      <p className="font-mono text-[10px] text-secondary">
        {memory.service_name ?? "unknown-service"} · {formatTimestamp(memory.recorded_at)}
      </p>
    </div>
  );
}
