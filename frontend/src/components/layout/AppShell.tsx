import { useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import {
  Activity,
  Bot,
  Brain,
  ChevronLeft,
  ChevronRight,
  Database,
  FileBarChart2,
  FilePlus2,
  FlaskConical,
  GitCompare,
  History,
  Home,
  LayoutDashboard,
  LogOut,
  Menu,
  MessageSquarePlus,
  Radio,
  Server,
  Settings,
  ShieldCheck,
  UserCheck,
  Users,
  X,
} from "lucide-react";
import { BrandMarkStatic } from "@/components/shared/BrandMarkStatic";
import { SoundToggle } from "@/components/shared/SoundToggle";
import { ThemeToggle } from "@/components/shared/ThemeToggle";
import { Alert, Badge, Button } from "@/components/ui";
import { type AppPage, useSentinelStore } from "@/hooks/useSentinelStore";
import { cn } from "@/lib/utils";

interface NavItem {
  id: AppPage;
  label: string;
  group: "Operations" | "Hindsight Memory" | "Defense & Lab" | "System";
  icon: typeof LayoutDashboard;
}

const NAV_ITEMS: NavItem[] = [
  { id: "overview", label: "Overview", group: "Operations", icon: LayoutDashboard },
  { id: "submit", label: "Submit Incident", group: "Operations", icon: FilePlus2 },
  { id: "analysis", label: "Incident Analysis", group: "Operations", icon: Activity },
  { id: "history", label: "Incident History", group: "Operations", icon: History },
  { id: "memory", label: "Hindsight Intelligence", group: "Hindsight Memory", icon: Brain },
  { id: "compare", label: "Memory ON / OFF", group: "Hindsight Memory", icon: GitCompare },
  { id: "feedback", label: "Engineer Feedback", group: "Hindsight Memory", icon: MessageSquarePlus },
  { id: "response", label: "Response Center", group: "Defense & Lab", icon: ShieldCheck },
  { id: "monitoring", label: "Live Monitoring", group: "Defense & Lab", icon: Radio },
  { id: "ai-analyst", label: "AI Analyst", group: "Defense & Lab", icon: Bot },
  { id: "assets", label: "Asset Management", group: "Defense & Lab", icon: Server },
  { id: "reports", label: "Reports & Analytics", group: "Defense & Lab", icon: FileBarChart2 },
  { id: "simulations", label: "Simulation Lab", group: "Defense & Lab", icon: FlaskConical },
  { id: "team", label: "Team & Access", group: "System", icon: Users },
  { id: "auth", label: "Secure Gateway", group: "System", icon: UserCheck },
  { id: "settings", label: "Settings", group: "System", icon: Settings },
];

const GROUPS: Array<NavItem["group"]> = [
  "Operations",
  "Hindsight Memory",
  "Defense & Lab",
  "System",
];

export function AppShell({ children }: { children: ReactNode }) {
  const {
    activePage,
    setActivePage,
    dataOrigin,
    statusBanner,
    user,
    signOut,
    actionError,
    clearActionError,
  } = useSentinelStore();
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);

  const currentItem = NAV_ITEMS.find((item) => item.id === activePage) ?? NAV_ITEMS[0];

  const handleSelectPage = (page: AppPage) => {
    setActivePage(page);
    setMobileMenuOpen(false);
  };

  const renderSidebarContent = (collapsed: boolean) => (
    <div className="flex h-full flex-col justify-between overflow-y-auto bg-[var(--bg-secondary)] px-3 py-4">
      <div className="space-y-5">
        <div
          className={cn(
            "flex items-center gap-2 px-1",
            collapsed ? "flex-col justify-center" : "justify-between",
          )}
        >
          <Link
            to="/"
            className={cn(
              "flex items-center gap-2.5",
              collapsed ? "shrink-0 justify-center" : "min-w-0",
            )}
          >
            <BrandMarkStatic variantType="sidebar" showWordmark={!collapsed} />
          </Link>
          <button
            type="button"
            aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            onClick={() => setSidebarCollapsed((v) => !v)}
            className="hidden shrink-0 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-1.5 text-secondary hover:text-primary lg:inline-flex"
          >
            {collapsed ? <ChevronRight className="h-3.5 w-3.5" /> : <ChevronLeft className="h-3.5 w-3.5" />}
          </button>
        </div>

        <nav aria-label="Primary Navigation" className="space-y-4">
          <div>
            <Link
              to="/"
              title="Landing Overview"
              className="flex w-full items-center gap-2.5 rounded-lg border border-transparent px-2.5 py-1.5 text-xs font-medium text-secondary transition-colors hover:bg-[var(--bg-surface)] hover:text-primary"
            >
              <Home className="h-4 w-4 shrink-0 text-secondary" aria-hidden="true" />
              {!collapsed ? <span>Public Overview</span> : null}
            </Link>
          </div>

          {GROUPS.map((group) => (
            <div key={group} className="space-y-1">
              {!collapsed ? (
                <p className="px-2.5 text-[10px] font-medium uppercase tracking-wider text-muted">
                  {group}
                </p>
              ) : null}
              <div className="space-y-0.5">
                {NAV_ITEMS.filter((item) => item.group === group).map((item) => {
                  const Icon = item.icon;
                  const active = item.id === activePage;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      title={item.label}
                      onClick={() => handleSelectPage(item.id)}
                      className={cn(
                        "flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-left text-xs font-medium transition-colors",
                        collapsed && "justify-center px-2",
                        active
                          ? "border-l-2 border-accent bg-[var(--bg-surface)] text-primary"
                          : "border border-transparent text-secondary hover:bg-[var(--bg-surface)]/70 hover:text-primary",
                      )}
                    >
                      <Icon
                        className={cn("h-4 w-4 shrink-0", active ? "text-accent" : "text-secondary")}
                        aria-hidden="true"
                      />
                      {!collapsed ? <span className="truncate">{item.label}</span> : null}
                    </button>
                  );
                })}
              </div>
            </div>
          ))}
        </nav>
      </div>

      <div className="mt-4 space-y-2.5 border-t border-[var(--border-subtle)] pt-3">
        {!collapsed ? (
          <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-2.5">
            <div className="flex items-center justify-between gap-2">
              <span className="truncate text-xs font-semibold text-primary">
                {user?.fullName ?? "Not signed in"}
              </span>
              <Badge variant={user?.authSource === "supabase" ? "emerald" : "amber"}>
                {user?.authSource === "supabase" ? "Auth" : "Demo"}
              </Badge>
            </div>
            <p className="mt-1 truncate font-mono text-[10px] text-secondary">
              {user?.organizationName ?? "Guest access"}
            </p>
          </div>
        ) : null}

        {user ? (
          <Button
            variant="ghost"
            size="sm"
            title="Sign out"
            className={cn(
              "w-full text-secondary hover:text-primary",
              collapsed ? "justify-center px-0" : "justify-start",
            )}
            onClick={() => void signOut()}
          >
            <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
            {!collapsed ? <span>Sign out</span> : null}
          </Button>
        ) : null}
      </div>
    </div>
  );

  return (
    <div className="flex min-h-screen bg-[var(--bg-canvas)] text-primary">
      <aside
        className={cn(
          "hidden shrink-0 border-r border-[var(--border-subtle)] transition-[width] duration-200 lg:block",
          sidebarCollapsed ? "w-[74px]" : "w-64",
        )}
      >
        <div className="sticky top-0 h-screen">{renderSidebarContent(sidebarCollapsed)}</div>
      </aside>

      {mobileMenuOpen ? (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div
            className="fixed inset-0 bg-black/70 backdrop-blur-sm"
            onClick={() => setMobileMenuOpen(false)}
          />
          <aside className="relative z-10 h-full w-64 border-r border-[var(--border-subtle)]">
            <button
              type="button"
              aria-label="Close navigation menu"
              onClick={() => setMobileMenuOpen(false)}
              className="absolute right-3 top-4 z-20 rounded-md p-1 text-secondary hover:bg-surface-elevated hover:text-primary"
            >
              <X className="h-4 w-4" />
            </button>
            {renderSidebarContent(false)}
          </aside>
        </div>
      ) : null}

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 border-b border-[var(--border-subtle)] bg-[var(--bg-canvas)]/95 px-4 py-3 backdrop-blur-sm sm:px-6">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <button
                type="button"
                aria-label="Open navigation menu"
                onClick={() => setMobileMenuOpen(true)}
                className="rounded-lg border border-[var(--border-strong)] bg-[var(--bg-surface)] p-2 text-secondary hover:text-primary lg:hidden"
              >
                <Menu className="h-4 w-4" />
              </button>
              <div>
                <h1 className="font-display text-lg font-semibold tracking-tight text-primary sm:text-xl">
                  {currentItem.label}
                </h1>
                <p className="text-xs text-secondary">
                  From Incident to Intelligence
                </p>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <ThemeToggle />
              <SoundToggle />

              <Badge variant={dataOrigin === "live_backend" ? "emerald" : "amber"}>
                <Database className="h-3 w-3" aria-hidden="true" />
                <span>
                  {dataOrigin === "live_backend"
                    ? "LIVE BACKEND API"
                    : "MOCK DEMO DATA (Offline)"}
                </span>
              </Badge>

              <Button
                size="sm"
                variant="outline"
                onClick={() => setActivePage("compare")}
                className="hidden sm:inline-flex"
              >
                <GitCompare className="h-3.5 w-3.5 text-accent" aria-hidden="true" />
                <span>Memory ON/OFF</span>
              </Button>

              <Button size="sm" onClick={() => setActivePage("submit")}>
                <FilePlus2 className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Report incident</span>
              </Button>
            </div>
          </div>
        </header>

        <main className="mx-auto w-full max-w-[1440px] flex-1 space-y-5 p-4 sm:p-6">
          {statusBanner ? (
            <Alert variant="warning" title="Offline / Demo Fallback Active">
              {statusBanner}
            </Alert>
          ) : null}

          {actionError ? (
            <Alert variant="error" title="Operation Notice">
              <div className="flex items-center justify-between gap-4">
                <span>{actionError}</span>
                <button
                  type="button"
                  onClick={clearActionError}
                  className="text-xs font-semibold underline hover:text-primary"
                >
                  Dismiss
                </button>
              </div>
            </Alert>
          ) : null}

          {children}
        </main>
      </div>
    </div>
  );
}
