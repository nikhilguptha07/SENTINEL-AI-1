import { SentinelApiError } from "@/services/httpClient";
import type { DataSourceOrigin, FeedbackRecord } from "@/types/api";

/**
 * Select the chronologically newest feedback record regardless of backend/mock ordering.
 */
export function selectLatestFeedback(
  history: FeedbackRecord[] | undefined,
): FeedbackRecord | undefined {
  if (!history || history.length === 0) return undefined;
  let best = history[0];
  let bestMs = Date.parse(best.created_at);
  for (let i = 1; i < history.length; i += 1) {
    const candidate = history[i];
    const candMs = Date.parse(candidate.created_at);
    const bestValid = Number.isFinite(bestMs);
    const candValid = Number.isFinite(candMs);
    if (candValid && (!bestValid || candMs > bestMs || (candMs === bestMs && i > 0))) {
      best = candidate;
      bestMs = candMs;
    }
  }
  return best;
}

export interface OriginProbeEntry {
  origin: DataSourceOrigin | null;
  fallbackWarning: string | null;
}

/**
 * Derive a single consistent data-origin label and banner across concurrent dashboard requests
 * so mock fallback data is never hidden behind a live-backend label.
 */
export function resolveDashboardOriginAndBanner(
  listEntry: { origin: DataSourceOrigin; fallbackWarning: string | null },
  secondaryEntries: OriginProbeEntry[],
): { origin: DataSourceOrigin; statusBanner: string | null } {
  const allWarnings = [
    listEntry.fallbackWarning,
    ...secondaryEntries.map((entry) => entry.fallbackWarning),
  ].filter((warning): warning is string => Boolean(warning));
  const hasMockOrigin =
    listEntry.origin === "mock_adapter" ||
    secondaryEntries.some((entry) => entry.origin === "mock_adapter");
  return {
    origin: hasMockOrigin ? "mock_adapter" : "live_backend",
    statusBanner:
      allWarnings[0] ??
      (hasMockOrigin && listEntry.origin !== "mock_adapter"
        ? "Some dashboard telemetry is displaying Mock Demo Adapter data."
        : null),
  };
}

/** Return true if any rejected settled result is an HTTP 401 authentication failure. */
export function isUnauthorizedError(reason: unknown): boolean {
  return reason instanceof SentinelApiError && reason.status === 401;
}

/** Return true if the rejection represents an explicit HTTP 404 (deleted or missing resource). */
export function isNotFoundError(reason: unknown): boolean {
  return reason instanceof SentinelApiError && reason.status === 404;
}

/**
 * Prune deleted or explicitly missing incident IDs from local caches while preserving
 * off-page incidents when the server returns a partial paginated list.
 */
export function pruneAndMergeIncidentCache<T>(
  previous: Record<string, T>,
  patch: Record<string, T>,
  options: {
    activeIds: Set<string>;
    notFoundIds: Set<string>;
    hasCompleteIncidentList: boolean;
  },
): Record<string, T> {
  const next: Record<string, T> = {};
  for (const [key, value] of Object.entries(previous)) {
    const keep =
      !options.notFoundIds.has(key) &&
      (!options.hasCompleteIncidentList || options.activeIds.has(key));
    if (keep) {
      next[key] = value;
    }
  }
  return { ...next, ...patch };
}
