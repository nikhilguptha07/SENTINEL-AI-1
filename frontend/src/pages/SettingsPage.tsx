import { CheckCircle2, RefreshCw, RotateCcw, Server, ShieldCheck, Sliders, XCircle } from "lucide-react";
import { MotionPreferences } from "@/components/shared/MotionPreferences";
import { SoundToggle } from "@/components/shared/SoundToggle";
import { ThemeToggle } from "@/components/shared/ThemeToggle";
import { Alert, Badge, Button, Card, CardContent, CardDescription, CardHeader, CardTitle, Select } from "@/components/ui";
import { useSentinelStore } from "@/hooks/useSentinelStore";
import { getPublicConfigSummary, isMockFallbackAllowed } from "@/lib/supabase";
import type { AdapterMode } from "@/types/api";

function CheckStatusBadge({ ok }: { ok: boolean | null }) {
  if (ok === null) {
    return (
      <Badge variant="amber">
        <span>Unavailable</span>
      </Badge>
    );
  }
  return (
    <Badge variant={ok ? "teal" : "neutral"}>
      {ok ? (
        <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
      ) : (
        <XCircle className="h-3 w-3" aria-hidden="true" />
      )}
      <span>{ok ? "Configured / Ready" : "Not Configured"}</span>
    </Badge>
  );
}

export function SettingsPage() {
  const {
    adapterMode,
    setAdapterMode,
    dataOrigin,
    backendHealth,
    refreshDashboard,
    resetMockDemo,
    loadingData,
    user,
    userRole,
    orgContextStatus,
    orgContextMessage,
    hindsightBankId,
  } = useSentinelStore();

  const publicConfig = getPublicConfigSummary();
  const mockAllowed = isMockFallbackAllowed();

  return (
    <div className="mx-auto max-w-4xl space-y-5">
      {/* Experience, Theme, Audio & Adaptive Rendering */}
      <Card variant="holographic">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Sliders className="h-4 w-4 text-accent" aria-hidden="true" />
            <span>Experience, Audio & Adaptive 3D Preferences</span>
          </CardTitle>
          <CardDescription>
            Audio is muted by default and unlocks only upon user interaction. Preferences persist in
            browser storage.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-[var(--border-subtle)] bg-canvas/60 p-4">
            <div className="space-y-1">
              <p className="text-xs font-semibold text-primary">Theme & Cinematic Audio Controls</p>
              <p className="text-[11px] text-secondary">
                Switch Dark/Light 60-30-10 theme and manage sound volume.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-3">
              <ThemeToggle />
              <SoundToggle showVolumeSlider />
            </div>
          </div>

          <MotionPreferences />
        </CardContent>
      </Card>

      {/* Backend API Mode */}
      <Card variant="elevated">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Server className="h-4 w-4 text-accent" aria-hidden="true" />
            <span>API Integration & Adapter Mode</span>
          </CardTitle>
          <CardDescription>
            Seamlessly switch between live FastAPI endpoints (`backend/`) and the replaceable
            in-browser Mock API Adapter during development.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="space-y-1.5">
              <label htmlFor="adapter-mode-select" className="text-xs font-medium text-secondary">
                API Client Mode
              </label>
              <Select
                id="adapter-mode-select"
                value={adapterMode}
                disabled={!mockAllowed}
                onChange={(e) => setAdapterMode(e.target.value as AdapterMode)}
              >
                {mockAllowed ? (
                  <>
                    <option value="auto">Auto (Prefer Live API, fallback to Mock)</option>
                    <option value="live">Live Backend API Only</option>
                    <option value="mock">Mock Demo Adapter Only</option>
                  </>
                ) : (
                  <option value="live">Live Backend API Only (Production Safe)</option>
                )}
              </Select>
            </div>

            <div className="flex items-end gap-2">
              <Button
                variant="secondary"
                onClick={() => void refreshDashboard()}
                disabled={loadingData}
              >
                <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{loadingData ? "Checking..." : "Re-check Backend Health"}</span>
              </Button>

              {dataOrigin === "mock_adapter" ? (
                <Button variant="outline" onClick={() => void resetMockDemo()}>
                  <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Reset Mock Data</span>
                </Button>
              ) : null}
            </div>
          </div>

          <Alert variant={dataOrigin === "live_backend" ? "success" : "info"}>
            Active Data Origin: <strong>{dataOrigin}</strong> · Configured Backend URL:{" "}
            <code className="font-mono">
              {publicConfig.apiBaseUrlConfigured
                ? publicConfig.apiBaseUrl
                : "MISSING (set VITE_API_BASE_URL)"}
            </code>
          </Alert>
        </CardContent>
      </Card>

      {/* Health Diagnostics */}
      <Card variant="glass">
        <CardHeader>
          <CardTitle>Backend `/health` Diagnostics</CardTitle>
          <CardDescription>
            Live status reported by `GET /health` (or mock diagnostics when backend is offline)
          </CardDescription>
        </CardHeader>
        <CardContent className="grid gap-3 sm:grid-cols-2">
          <div className="flex items-center justify-between rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-secondary)] p-3 text-xs">
            <span>Service</span>
            <span className="font-mono text-accent">
              {backendHealth?.service ?? "unknown"}
            </span>
          </div>
          <div className="flex items-center justify-between rounded-xl border border-[var(--border-subtle)] bg-canvas/60 p-3 text-xs">
            <span>Environment</span>
            <span className="font-mono text-primary">
              {backendHealth?.environment ?? "unknown"}
            </span>
          </div>
          <div className="flex items-center justify-between rounded-xl border border-[var(--border-subtle)] bg-canvas/60 p-3 text-xs">
            <span>Shared Memory Package</span>
            <CheckStatusBadge ok={backendHealth ? backendHealth.checks.memory_module_importable : null} />
          </div>
          <div className="flex items-center justify-between rounded-xl border border-[var(--border-subtle)] bg-canvas/60 p-3 text-xs">
            <span>Groq LLM Configured</span>
            <CheckStatusBadge ok={backendHealth ? backendHealth.checks.groq_configured : null} />
          </div>
          <div className="flex items-center justify-between rounded-xl border border-[var(--border-subtle)] bg-canvas/60 p-3 text-xs">
            <span>Hindsight Cloud Configured</span>
            <CheckStatusBadge ok={backendHealth ? backendHealth.checks.hindsight_configured : null} />
          </div>
          <div className="flex items-center justify-between rounded-xl border border-[var(--border-subtle)] bg-canvas/60 p-3 text-xs">
            <span>Supabase Backend Configured</span>
            <CheckStatusBadge ok={backendHealth ? backendHealth.checks.supabase_configured : null} />
          </div>
        </CardContent>
      </Card>

      {/* Security Guarantee */}
      <Card className="border-[var(--border-subtle)] bg-[var(--bg-surface)]">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-emerald-500" aria-hidden="true" />
            <span>Client Security & Public Configuration</span>
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-2 text-xs text-primary">
          <p>
            <strong>Frontend Public URL:</strong>{" "}
            <code className="font-mono text-accent">
              {publicConfig.supabaseUrlPreview}
            </code>
          </p>
          <p>
            <strong>Active Organization:</strong>{" "}
            <code className="font-mono text-secondary">
              {user?.organizationId || "None (no verified organization membership)"}
            </code>
          </p>
          <p>
            <strong>Membership Status / Role:</strong>{" "}
            <code className="font-mono text-secondary">
              {orgContextStatus}
              {userRole ? ` (${userRole})` : ""}
            </code>
          </p>
          <p>
            <strong>Hindsight Tenant Bank:</strong>{" "}
            <code className="font-mono text-secondary">
              {hindsightBankId ?? "Unavailable (no verified organization)"}
            </code>
          </p>
          {orgContextMessage ? (
            <Alert variant="warning" title="Organization Context Notice">
              {orgContextMessage}
            </Alert>
          ) : null}
          <p className="text-secondary">
            Security guarantee: Server-side privileged credentials (Groq, Hindsight, and Supabase
            service-role keys) are strictly excluded from browser code and{" "}
            <code>VITE_*</code> environment variables.
          </p>
        </CardContent>
      </Card>
    </div>
  );
}
