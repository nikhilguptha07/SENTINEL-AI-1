import type { AppPage } from "@/hooks/useSentinelStore";

export const PAGE_TO_PATH: Record<AppPage, string> = {
  overview: "/dashboard",
  submit: "/incidents/new",
  analysis: "/analysis",
  history: "/history",
  memory: "/memory",
  compare: "/compare",
  feedback: "/feedback",
  response: "/response",
  monitoring: "/monitoring",
  "ai-analyst": "/ai-analyst",
  assets: "/assets",
  reports: "/reports",
  simulations: "/simulations",
  team: "/team",
  auth: "/auth",
  settings: "/settings",
};

export const PATH_TO_PAGE: Record<string, AppPage> = Object.fromEntries(
  Object.entries(PAGE_TO_PATH).map(([page, path]) => [path, page as AppPage]),
);
