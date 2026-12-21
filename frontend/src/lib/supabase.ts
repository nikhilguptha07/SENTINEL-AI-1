import { createClient, type Session, type SupabaseClient } from "@supabase/supabase-js";

const SUPABASE_URL = import.meta.env.VITE_SUPABASE_URL ?? "";
const SUPABASE_ANON_KEY = import.meta.env.VITE_SUPABASE_ANON_KEY ?? "";
const DEMO_SESSION_STORAGE_KEY = "sentinel.dev_demo_session.v1";

export interface AuthEnvFlags {
  PROD?: boolean;
  VITE_API_BASE_URL?: string;
  VITE_ENABLE_MOCK_FALLBACK?: string;
  VITE_ENABLE_DEMO_AUTH?: string;
  VITE_SUPABASE_URL?: string;
  VITE_SUPABASE_ANON_KEY?: string;
}

function getRuntimeEnv(override?: AuthEnvFlags): AuthEnvFlags {
  if (override) return override;
  return {
    PROD: import.meta.env.PROD,
    VITE_API_BASE_URL: import.meta.env.VITE_API_BASE_URL,
    VITE_ENABLE_MOCK_FALLBACK: import.meta.env.VITE_ENABLE_MOCK_FALLBACK,
    VITE_ENABLE_DEMO_AUTH: import.meta.env.VITE_ENABLE_DEMO_AUTH,
    VITE_SUPABASE_URL: SUPABASE_URL,
    VITE_SUPABASE_ANON_KEY: SUPABASE_ANON_KEY,
  };
}

/**
 * Resolve the backend API base URL without falling back to localhost in production builds.
 */
export function resolveApiBaseUrl(envOverride?: AuthEnvFlags): string {
  const env = getRuntimeEnv(envOverride);
  const configured = (env.VITE_API_BASE_URL ?? "").trim().replace(/\/+$/, "");
  if (configured) return configured;
  return env.PROD ? "" : "http://localhost:8000";
}

/** Check whether public Supabase configuration contains real project credentials. */
export function isSupabaseConfigured(envOverride?: AuthEnvFlags): boolean {
  const env = getRuntimeEnv(envOverride);
  const url = env.VITE_SUPABASE_URL ?? "";
  const anonKey = env.VITE_SUPABASE_ANON_KEY ?? "";
  return Boolean(
    url &&
      anonKey &&
      !url.includes("your-project-ref") &&
      !anonKey.includes("your_supabase_anon_key"),
  );
}

/**
 * Allow local mock fallback ONLY in non-production builds unless explicitly disabled.
 * Production builds (`import.meta.env.PROD`) strictly disable mock fallbacks so failures surface safely.
 */
export function isMockFallbackAllowed(envOverride?: AuthEnvFlags): boolean {
  const env = getRuntimeEnv(envOverride);
  if (env.PROD) {
    return false;
  }
  return env.VITE_ENABLE_MOCK_FALLBACK !== "false";
}

/**
 * Local demo authentication requires non-production mode and explicit permission.
 * Enabling mock fallback alone never auto-authenticates; operators must still initiate a demo session.
 */
export function isDemoAuthAllowed(envOverride?: AuthEnvFlags): boolean {
  const env = getRuntimeEnv(envOverride);
  if (env.PROD) {
    return false;
  }
  return isMockFallbackAllowed(env) && env.VITE_ENABLE_DEMO_AUTH !== "false";
}

let cachedClient: SupabaseClient | null = null;

/** Return a lazy-initialized Supabase browser client using public anon configuration only. */
export function getSupabaseClient(): SupabaseClient | null {
  if (!isSupabaseConfigured()) {
    return null;
  }
  if (!cachedClient) {
    cachedClient = createClient(SUPABASE_URL, SUPABASE_ANON_KEY, {
      auth: {
        persistSession: true,
        autoRefreshToken: true,
      },
    });
  }
  return cachedClient;
}

export interface AuthUserProfile {
  id: string;
  email: string;
  fullName: string;
  organizationId: string;
  organizationName: string;
  authSource: "supabase" | "demo_local";
  accessToken: string | null;
}

export const DEFAULT_DEMO_ORG_ID = "550e8400-e29b-41d4-a716-446655440000";

/** Verify whether the active profile represents an authorized operator or permitted dev demo session. */
export function isAuthorizedSession(
  profile: AuthUserProfile | null,
  demoAllowed = isDemoAuthAllowed(),
): boolean {
  if (!profile) return false;
  if (profile.authSource === "supabase") {
    return Boolean(profile.accessToken && profile.accessToken.trim().length > 0);
  }
  if (profile.authSource === "demo_local") {
    return demoAllowed;
  }
  return false;
}

/**
 * Determine whether protected dashboard data fetches may run for the current session state.
 * Public visitors and initializing sessions must never trigger protected API requests.
 */
export function shouldTriggerProtectedFetch({
  authLoading,
  user,
  demoAuthAllowed,
}: {
  authLoading: boolean;
  user: AuthUserProfile | null;
  demoAuthAllowed: boolean;
}): boolean {
  if (authLoading) return false;
  return isAuthorizedSession(user, demoAuthAllowed);
}

/** Restrict post-login redirects strictly to safe internal app routes (never external URLs or /auth loops). */
export function sanitizeRedirectPath(
  rawPath: string | null | undefined,
  fallback = "/dashboard",
): string {
  if (!rawPath) return fallback;
  const trimmed = rawPath.trim();
  if (!trimmed.startsWith("/") || trimmed.startsWith("//") || trimmed.includes("\\")) {
    return fallback;
  }
  if (trimmed === "/auth" || trimmed.startsWith("/auth?")) {
    return fallback;
  }
  return trimmed;
}

export function createDemoOperatorProfile(
  email = "nikhil@sentinel-ops.local",
  roleLabel = "Demo Operator",
): AuthUserProfile {
  return {
    id: "11111111-2222-3333-4444-555555555555",
    email,
    fullName: `Nikhil (${roleLabel})`,
    organizationId: DEFAULT_DEMO_ORG_ID,
    organizationName: "SENTINEL Ops Demo Org",
    authSource: "demo_local",
    accessToken: null,
  };
}

export function readStoredDemoSession(envOverride?: AuthEnvFlags): AuthUserProfile | null {
  if (typeof window === "undefined") return null;
  if (!isDemoAuthAllowed(envOverride)) {
    try {
      window.sessionStorage.removeItem(DEMO_SESSION_STORAGE_KEY);
    } catch {
      // ignore storage errors
    }
    return null;
  }
  try {
    const raw = window.sessionStorage.getItem(DEMO_SESSION_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as AuthUserProfile;
    return isAuthorizedSession(parsed, true) && parsed.authSource === "demo_local" ? parsed : null;
  } catch {
    return null;
  }
}

export function writeStoredDemoSession(
  profile: AuthUserProfile,
  envOverride?: AuthEnvFlags,
): void {
  if (typeof window === "undefined" || !isDemoAuthAllowed(envOverride)) return;
  try {
    window.sessionStorage.setItem(DEMO_SESSION_STORAGE_KEY, JSON.stringify(profile));
  } catch {
    // ignore storage errors
  }
}

export function clearStoredDemoSession(): void {
  if (typeof window === "undefined") return;
  try {
    window.sessionStorage.removeItem(DEMO_SESSION_STORAGE_KEY);
  } catch {
    // ignore storage errors
  }
}

export interface SignUpMetadataOptions {
  fullName: string;
  organizationName?: string;
  joinDemoOrg?: boolean;
  inviteToken?: string;
  envOverride?: AuthEnvFlags;
}

export interface SignUpUserMetadata {
  full_name: string;
  organization_name?: string;
  organization_id?: string;
  invite_token?: string;
  is_demo: boolean;
}

export interface ResolvedSupabaseOrganization {
  organizationId: string;
  organizationName?: string;
  isDemo?: boolean;
  role?: string;
}

interface OrganizationEmbedRow {
  id?: string | null;
  name?: string | null;
  is_demo?: boolean | null;
}

interface MembershipQueryRow {
  organization_id?: string | null;
  role?: string | null;
  organizations?: OrganizationEmbedRow | OrganizationEmbedRow[] | null;
}

function unwrapOrganizationEmbed(
  embed: OrganizationEmbedRow | OrganizationEmbedRow[] | null | undefined,
): OrganizationEmbedRow | null {
  if (!embed) return null;
  return Array.isArray(embed) ? (embed[0] ?? null) : embed;
}

/**
 * Build auth.signUp user_metadata aligned with the DB handle_new_user() trigger.
 * Never attaches DEFAULT_DEMO_ORG_ID or is_demo=true for standard production signups.
 */
export function buildSignUpMetadata(options: SignUpMetadataOptions): SignUpUserMetadata {
  const trimmedName = options.fullName.trim();
  const trimmedOrg = options.organizationName?.trim();
  const allowDemoJoin =
    Boolean(options.joinDemoOrg) && isDemoAuthAllowed(options.envOverride);

  const metadata: SignUpUserMetadata = {
    full_name: trimmedName,
    is_demo: false,
  };

  if (trimmedOrg) {
    metadata.organization_name = trimmedOrg;
  }

  const trimmedInviteToken = options.inviteToken?.trim();
  if (trimmedInviteToken) {
    metadata.invite_token = trimmedInviteToken;
    return metadata;
  }

  if (allowDemoJoin) {
    metadata.organization_id = DEFAULT_DEMO_ORG_ID;
    metadata.organization_name = trimmedOrg || "SENTINEL Demo Organization";
    metadata.is_demo = true;
  }

  return metadata;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ORG_PAGE_SIZE = 100;
const MAX_ORG_PAGES = 10;

export function isUuid(value: string | null | undefined): boolean {
  return typeof value === "string" && UUID_RE.test(value.trim());
}

function demoRank(isDemo: boolean | null | undefined): number {
  if (isDemo === false) return 2;
  if (isDemo === true) return 0;
  return 1;
}

function roleRank(role: string | null | undefined): number {
  if (role === "owner") return 3;
  if (role === "admin") return 2;
  if (role === "member") return 1;
  return 0;
}

export interface OrganizationResolutionResult {
  status: "resolved" | "missing_membership" | "lookup_error";
  organization: ResolvedSupabaseOrganization | null;
  errorMessage: string | null;
}

function isEmbedSchemaError(error: unknown): boolean {
  if (!error || typeof error !== "object") return false;
  const record = error as { code?: unknown; message?: unknown; details?: unknown };
  const haystack = [record.code, record.message, record.details]
    .filter((v): v is string => typeof v === "string")
    .join(" ")
    .toLowerCase();
  if (haystack.includes("rls") || haystack.includes("42501") || haystack.includes("permission denied")) {
    return false;
  }
  return (
    haystack.includes("pgrst200") ||
    haystack.includes("42703") ||
    haystack.includes("relationship") ||
    haystack.includes("is_demo") ||
    haystack.includes("organizations")
  );
}

async function queryMembershipRows(
  client: NonNullable<ReturnType<typeof getSupabaseClient>>,
  selectClause: string,
  userId?: string,
): Promise<{ rows: MembershipQueryRow[] | null; error: unknown }> {
  const collected: MembershipQueryRow[] = [];
  for (let page = 0; page < MAX_ORG_PAGES; page += 1) {
    let query = client.from("organization_members").select(selectClause) as unknown as {
      eq?: (column: string, value: string) => unknown;
      order?: (column: string, opts: { ascending: boolean }) => unknown;
      range?: (from: number, to: number) => Promise<{ data: unknown; error: unknown }>;
      limit?: (count: number) => Promise<{ data: unknown; error: unknown }>;
    };
    if (userId && typeof query.eq === "function") {
      query = query.eq("user_id", userId) as typeof query;
    }
    if (typeof query.order === "function") {
      query = query.order("organization_id", { ascending: true }) as typeof query;
    }

    const supportsPaging = typeof query.range === "function";
    const response = supportsPaging
      ? await query.range!(page * ORG_PAGE_SIZE, (page + 1) * ORG_PAGE_SIZE - 1)
      : typeof query.limit === "function"
        ? await query.limit(ORG_PAGE_SIZE)
        : { data: null, error: new Error("Query builder missing range/limit") };

    if (response.error || !Array.isArray(response.data)) {
      return { rows: null, error: response.error ?? new Error("Invalid membership response") };
    }
    collected.push(...(response.data as MembershipQueryRow[]));
    if (!supportsPaging || response.data.length < ORG_PAGE_SIZE) {
      return { rows: collected, error: null };
    }
  }
  return { rows: null, error: new Error("Organization membership pagination exceeded limit") };
}

export async function resolveUserOrganizationDetailed(
  client: NonNullable<ReturnType<typeof getSupabaseClient>>,
  userId?: string,
): Promise<OrganizationResolutionResult> {
  if (typeof client.from !== "function") {
    return {
      status: "lookup_error",
      organization: null,
      errorMessage: "Supabase client cannot query organization memberships.",
    };
  }
  try {
    let { rows: collected, error } = await queryMembershipRows(
      client,
      "organization_id, role, organizations(id, name, is_demo)",
      userId,
    );
    if (error && isEmbedSchemaError(error)) {
      // Retry without embedded organizations join ONLY on PostgREST schema/relation mismatch.
      ({ rows: collected, error } = await queryMembershipRows(
        client,
        "organization_id, role",
        userId,
      ));
    }

    if (error || !collected) {
      console.warn(
        "[sentinel-auth] Failed to load complete organization memberships; failing closed.",
      );
      return {
        status: "lookup_error",
        organization: null,
        errorMessage:
          "Unable to verify organization membership from Supabase. Confirm RLS policies and try again.",
      };
    }

    const rows = collected.filter(
      (row) => typeof row.organization_id === "string" && row.organization_id.trim().length > 0,
    );
    if (rows.length === 0) {
      return {
        status: "missing_membership",
        organization: null,
        errorMessage:
          "Your account does not belong to any organization yet. Ask an administrator to add your user to organization_members.",
      };
    }

    const ranked = [...rows].sort((a, b) => {
      const aOrg = unwrapOrganizationEmbed(a.organizations);
      const bOrg = unwrapOrganizationEmbed(b.organizations);
      const demoDiff = demoRank(bOrg?.is_demo) - demoRank(aOrg?.is_demo);
      if (demoDiff !== 0) return demoDiff;
      const roleDiff = roleRank(b.role) - roleRank(a.role);
      if (roleDiff !== 0) return roleDiff;
      return (a.organization_id ?? "").trim().localeCompare((b.organization_id ?? "").trim());
    });

    const chosen = ranked[0];
    const org = unwrapOrganizationEmbed(chosen.organizations);
    const organizationId = chosen.organization_id?.trim() ?? "";
    if (!organizationId) {
      return {
        status: "missing_membership",
        organization: null,
        errorMessage:
          "Your account does not belong to any organization yet. Ask an administrator to add your user to organization_members.",
      };
    }

    return {
      status: "resolved",
      organization: {
        organizationId,
        organizationName:
          typeof org?.name === "string" && org.name.trim() ? org.name.trim() : undefined,
        isDemo: typeof org?.is_demo === "boolean" ? org.is_demo : undefined,
        role: typeof chosen.role === "string" ? chosen.role : undefined,
      },
      errorMessage: null,
    };
  } catch {
    return {
      status: "lookup_error",
      organization: null,
      errorMessage: "Unexpected error while loading organization memberships.",
    };
  }
}

export async function resolveUserOrganizationFromSupabase(
  client: NonNullable<ReturnType<typeof getSupabaseClient>>,
  userId?: string,
): Promise<ResolvedSupabaseOrganization | null> {
  const result = await resolveUserOrganizationDetailed(client, userId);
  return result.organization;
}

export function sessionToProfile(session: Session): AuthUserProfile {
  const metadata = session.user.user_metadata ?? {};
  const rawOrgId =
    typeof metadata.organization_id === "string" && metadata.organization_id.trim()
      ? metadata.organization_id.trim()
      : "";
  return {
    id: session.user.id,
    email: session.user.email ?? "engineer@sentinel.local",
    fullName:
      typeof metadata.full_name === "string" && metadata.full_name.trim()
        ? metadata.full_name.trim()
        : (session.user.email?.split("@")[0] ?? "SRE Operator"),
    organizationId: rawOrgId,
    organizationName:
      typeof metadata.organization_name === "string" && metadata.organization_name.trim()
        ? metadata.organization_name.trim()
        : "Personal Workspace",
    authSource: "supabase",
    accessToken: session.access_token,
  };
}

export function getPublicConfigSummary() {
  const apiBaseUrl = resolveApiBaseUrl();
  return {
    apiBaseUrl,
    apiBaseUrlConfigured: Boolean(apiBaseUrl),
    supabaseConfigured: isSupabaseConfigured(),
    supabaseUrlPreview: isSupabaseConfigured()
      ? SUPABASE_URL
      : "Not configured (placeholder in .env)",
  };
}
