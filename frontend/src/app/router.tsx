import { lazy, Suspense, type ComponentType } from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import { AppShell } from "@/components/layout/AppShell";
import { SceneLoader } from "@/components/shared/SceneLoader";
import { ProtectedRoute } from "@/features/authentication";
import { LandingPage } from "@/features/landing";

const OverviewPage = lazy(() =>
  import("@/pages/OverviewPage").then((m) => ({ default: m.OverviewPage })),
);
const SubmitIncidentPage = lazy(() =>
  import("@/pages/SubmitIncidentPage").then((m) => ({ default: m.SubmitIncidentPage })),
);
const IncidentAnalysisPage = lazy(() =>
  import("@/pages/IncidentAnalysisPage").then((m) => ({ default: m.IncidentAnalysisPage })),
);
const IncidentHistoryPage = lazy(() =>
  import("@/pages/IncidentHistoryPage").then((m) => ({ default: m.IncidentHistoryPage })),
);
const MemoryIntelligencePage = lazy(() =>
  import("@/pages/MemoryIntelligencePage").then((m) => ({ default: m.MemoryIntelligencePage })),
);
const MemoryComparisonPage = lazy(() =>
  import("@/pages/MemoryComparisonPage").then((m) => ({ default: m.MemoryComparisonPage })),
);
const FeedbackPage = lazy(() =>
  import("@/pages/FeedbackPage").then((m) => ({ default: m.FeedbackPage })),
);
const ResponseCenterPage = lazy(() =>
  import("@/pages/ResponseCenterPage").then((m) => ({ default: m.ResponseCenterPage })),
);
const LiveMonitoringPage = lazy(() =>
  import("@/pages/CommandModulesPages").then((m) => ({ default: m.LiveMonitoringPage })),
);
const AiAnalystPage = lazy(() =>
  import("@/pages/CommandModulesPages").then((m) => ({ default: m.AiAnalystPage })),
);
const AssetManagementPage = lazy(() =>
  import("@/pages/CommandModulesPages").then((m) => ({ default: m.AssetManagementPage })),
);
const ReportsAnalyticsPage = lazy(() =>
  import("@/pages/CommandModulesPages").then((m) => ({ default: m.ReportsAnalyticsPage })),
);
const SimulationLabPage = lazy(() =>
  import("@/features/simulation-lab").then((m) => ({ default: m.SimulationLabPage })),
);
const AuthPage = lazy(() => import("@/pages/AuthPage").then((m) => ({ default: m.AuthPage })));
const TeamManagementPage = lazy(() =>
  import("@/pages/TeamManagementPage").then((m) => ({ default: m.TeamManagementPage })),
);
const AcceptInvitePage = lazy(() =>
  import("@/pages/AcceptInvitePage").then((m) => ({ default: m.AcceptInvitePage })),
);
const SettingsPage = lazy(() =>
  import("@/pages/SettingsPage").then((m) => ({ default: m.SettingsPage })),
);
const DesignSystemShowcase = lazy(() =>
  import("@/features/design-system").then((m) => ({ default: m.DesignSystemShowcase })),
);

const SHOW_DESIGN_SYSTEM =
  import.meta.env.DEV || import.meta.env.VITE_ENABLE_DESIGN_SHOWCASE === "true";

function RouteLoadingFallback() {
  return <SceneLoader label="Loading SENTINEL module..." className="min-h-[260px]" />;
}

function ConsoleView({ Component }: { Component: ComponentType }) {
  return (
    <ProtectedRoute>
      <AppShell>
        <Suspense fallback={<RouteLoadingFallback />}>
          <Component />
        </Suspense>
      </AppShell>
    </ProtectedRoute>
  );
}

export function AppRoutes() {
  return (
    <Routes>
      <Route path="/" element={<LandingPage />} />
      <Route path="/dashboard" element={<ConsoleView Component={OverviewPage} />} />
      <Route path="/incidents/new" element={<ConsoleView Component={SubmitIncidentPage} />} />
      <Route path="/analysis" element={<ConsoleView Component={IncidentAnalysisPage} />} />
      <Route path="/history" element={<ConsoleView Component={IncidentHistoryPage} />} />
      <Route path="/memory" element={<ConsoleView Component={MemoryIntelligencePage} />} />
      <Route path="/compare" element={<ConsoleView Component={MemoryComparisonPage} />} />
      <Route path="/feedback" element={<ConsoleView Component={FeedbackPage} />} />
      <Route path="/response" element={<ConsoleView Component={ResponseCenterPage} />} />
      <Route path="/monitoring" element={<ConsoleView Component={LiveMonitoringPage} />} />
      <Route path="/ai-analyst" element={<ConsoleView Component={AiAnalystPage} />} />
      <Route path="/assets" element={<ConsoleView Component={AssetManagementPage} />} />
      <Route path="/reports" element={<ConsoleView Component={ReportsAnalyticsPage} />} />
      <Route path="/simulations" element={<ConsoleView Component={SimulationLabPage} />} />
      <Route
        path="/auth"
        element={
          <Suspense fallback={<RouteLoadingFallback />}>
            <AuthPage />
          </Suspense>
        }
      />
      <Route path="/team" element={<ConsoleView Component={TeamManagementPage} />} />
      <Route
        path="/invite/:token"
        element={
          <Suspense fallback={<RouteLoadingFallback />}>
            <AcceptInvitePage />
          </Suspense>
        }
      />
      <Route path="/settings" element={<ConsoleView Component={SettingsPage} />} />
      {SHOW_DESIGN_SYSTEM ? (
        <Route
          path="/design-system"
          element={
            <Suspense fallback={<RouteLoadingFallback />}>
              <DesignSystemShowcase />
            </Suspense>
          }
        />
      ) : null}
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
