import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { useLocation, useNavigate } from "react-router-dom";
import { PAGE_TO_PATH, PATH_TO_PAGE } from "@/app/routes";
import {
  isNotFoundError,
  isUnauthorizedError,
  pruneAndMergeIncidentCache,
  resolveDashboardOriginAndBanner,
} from "@/hooks/sentinelCacheUtils";
import {
  hasOrgFetchMismatch,
  readPreferredOrgIdForUser,
  resolveSelectedMembership,
  writePreferredOrgIdForUser,
} from "@/hooks/orgContextUtils";
import { type AppPage, SentinelContext } from "@/hooks/useSentinelStore";
import {
  type AuthUserProfile,
  buildSignUpMetadata,
  clearStoredDemoSession,
  createDemoOperatorProfile,
  DEFAULT_DEMO_ORG_ID,
  getSupabaseClient,
  isAuthorizedSession,
  isDemoAuthAllowed,
  isMockFallbackAllowed,
  isSupabaseConfigured,
  isUuid,
  readStoredDemoSession,
  resolveApiBaseUrl,
  resolveUserOrganizationDetailed,
  sessionToProfile,
  shouldTriggerProtectedFetch,
  writeStoredDemoSession,
} from "@/lib/supabase";
import { INCIDENT_B_ID } from "@/services/mockApiAdapter";
import { SentinelApiError } from "@/services/httpClient";
import { classifyMemoryStatusError } from "@/pages/memoryBankStatus";
import { SentinelService } from "@/services/sentinelService";
import {
  DEFAULT_REST_FALLBACK_POLL_MS,
  IncidentWebSocketManager,
} from "@/services/wsClient";
import type {
  AdapterMode,
  AnalyzeIncidentRequest,
  CreateIncidentRequest,
  CreateInvitationRequest,
  CreateInvitationResponse,
  DataSourceOrigin,
  DemoCompareResponse,
  HealthResponse,
  IncidentAnalysisResponse,
  IncidentDetailResponse,
  IncidentMemoriesResponse,
  IncidentRealtimeEvent,
  IncidentSummaryItem,
  InviteableRole,
  MemoryReferenceItem,
  MessageProcessRequest,
  MessageProcessResponse,
  OperationalMetricsResponse,
  OrgContextStatus,
  OrganizationInvitationItem,
  OrganizationInvitationsResponse,
  OrganizationMembersResponse,
  OrganizationMembershipItem,
  OrganizationMemoryStatusFetchResult,
  AcceptInvitationResponse,
  RealtimeConnectionState,
  RemoveMemberResponse,
  SubmitFeedbackRequest,
  SubmitFeedbackResponse,
  UpdateMemberRoleResponse,
} from "@/types/api";

function isSameAuthProfile(a: AuthUserProfile | null, b: AuthUserProfile | null): boolean {
  if (a === b) return true;
  if (!a || !b) return false;
  return (
    a.id === b.id &&
    a.authSource === b.authSource &&
    a.accessToken === b.accessToken &&
    a.organizationId === b.organizationId
  );
}

export function SentinelProvider({ children }: { children: ReactNode }) {
  const location = useLocation();
  const navigate = useNavigate();

  const activePage: AppPage = PATH_TO_PAGE[location.pathname] ?? "overview";

  const setActivePage = useCallback(
    (page: AppPage) => {
      const targetPath = PAGE_TO_PATH[page] ?? "/dashboard";
      if (location.pathname !== targetPath) {
        navigate(targetPath);
      }
    },
    [location.pathname, navigate],
  );

  const mockAllowed = isMockFallbackAllowed();
  const demoAuthAllowed = isDemoAuthAllowed();

  // Enabling mock fallback alone never auto-authenticates: initial demo state restores ONLY an
  // explicitly initiated dev demo session from tab sessionStorage, or starts unauthenticated (`null`).
  const [user, setUser] = useState<AuthUserProfile | null>(() => readStoredDemoSession());
  const [userRole, setUserRole] = useState<string | null>(null);
  const [organizations, setOrganizations] = useState<OrganizationMembershipItem[]>([]);
  const [orgContextStatus, setOrgContextStatus] = useState<OrgContextStatus>(() => {
    const demo = readStoredDemoSession();
    return demo?.organizationId ? "resolved" : "idle";
  });
  const [orgContextMessage, setOrgContextMessage] = useState<string | null>(null);
  const [hindsightBankId, setHindsightBankId] = useState<string | null>(() => {
    const demo = readStoredDemoSession();
    return demo?.organizationId ? `sentinel-org-${demo.organizationId}` : null;
  });
  const [realtimeStatus, setRealtimeStatus] = useState<RealtimeConnectionState>("idle");
  const [realtimeLastEventAt, setRealtimeLastEventAt] = useState<string | null>(null);
  const [realtimeEventCount, setRealtimeEventCount] = useState<number>(0);
  const [realtimeError, setRealtimeError] = useState<string | null>(null);
  const [authLoading, setAuthLoading] = useState<boolean>(isSupabaseConfigured());
  const [authError, setAuthError] = useState<string | null>(null);
  const [sessionExpired, setSessionExpired] = useState<boolean>(false);

  const [adapterMode, setAdapterModeState] = useState<AdapterMode>(
    mockAllowed ? "auto" : "live",
  );
  const [dataOrigin, setDataOrigin] = useState<DataSourceOrigin>(
    mockAllowed ? "mock_adapter" : "live_backend",
  );
  const [backendHealth, setBackendHealth] = useState<HealthResponse | null>(null);
  const [statusBanner, setStatusBanner] = useState<string | null>(null);

  const [incidents, setIncidents] = useState<IncidentSummaryItem[]>([]);
  const [incidentDetails, setIncidentDetails] = useState<Record<string, IncidentDetailResponse>>({});
  const [memoriesByIncident, setMemoriesByIncident] = useState<
    Record<string, MemoryReferenceItem[]>
  >({});
  const [memoryBankIdByIncident, setMemoryBankIdByIncident] = useState<Record<string, string>>({});
  const [liveMemoryByIncident, setLiveMemoryByIncident] = useState<
    Record<string, IncidentMemoriesResponse>
  >({});
  const [metrics, setMetrics] = useState<OperationalMetricsResponse | null>(null);
  const [selectedIncidentId, setSelectedIncidentId] = useState<string>("");
  const [lastComparison, setLastComparison] = useState<DemoCompareResponse | null>(null);

  const [loadingData, setLoadingData] = useState<boolean>(false);
  const [actionLoading, setActionLoading] = useState<boolean>(false);
  const [actionError, setActionError] = useState<string | null>(null);

  const userRef = useRef<AuthUserProfile | null>(user);
  userRef.current = user;

  const tokenRef = useRef<string | null>(null);
  tokenRef.current = user?.accessToken ?? null;

  const selectedIncidentIdRef = useRef<string>(selectedIncidentId);
  selectedIncidentIdRef.current = selectedIncidentId;

  const sessionEpochRef = useRef<number>(0);
  const authOperationIdRef = useRef<number>(0);
  const lastDashboardKeyRef = useRef<string>("");
  const refreshInFlightRef = useRef<Promise<void> | null>(null);
  const memoryRefreshInFlightRef = useRef<Map<string, Promise<IncidentMemoriesResponse | null>>>(
    new Map(),
  );
  const mountedRef = useRef<boolean>(true);
  const incidentsRef = useRef<IncidentSummaryItem[]>(incidents);
  incidentsRef.current = incidents;
  const organizationsRef = useRef<OrganizationMembershipItem[]>(organizations);
  organizationsRef.current = organizations;
  const incidentDetailsRef = useRef<Record<string, IncidentDetailResponse>>(incidentDetails);
  incidentDetailsRef.current = incidentDetails;
  const wsManagerRef = useRef<IncidentWebSocketManager | null>(null);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const service = useMemo(() => {
    const apiBaseUrl = resolveApiBaseUrl();
    return new SentinelService(apiBaseUrl, () => tokenRef.current, adapterMode, mockAllowed);
  }, [adapterMode, mockAllowed]);

  const resetSessionData = useCallback(() => {
    sessionEpochRef.current += 1;
    lastDashboardKeyRef.current = "";
    refreshInFlightRef.current = null;
    memoryRefreshInFlightRef.current.clear();
    setBackendHealth(null);
    setStatusBanner(null);
    setIncidents([]);
    setIncidentDetails({});
    setMemoriesByIncident({});
    setMemoryBankIdByIncident({});
    setLiveMemoryByIncident({});
    setMetrics(null);
    setLastComparison(null);
    setSelectedIncidentId("");
    setUserRole(null);
    setOrganizations([]);
    setOrgContextStatus("idle");
    setOrgContextMessage(null);
    setHindsightBankId(null);
    wsManagerRef.current?.disconnect();
    wsManagerRef.current = null;
    setRealtimeStatus("idle");
    setRealtimeLastEventAt(null);
    setRealtimeEventCount(0);
    setRealtimeError(null);
    setActionError(null);
    setActionLoading(false);
    setLoadingData(false);
  }, []);

  const clearTenantCaches = useCallback(() => {
    memoryRefreshInFlightRef.current.clear();
    wsManagerRef.current?.disconnect();
    wsManagerRef.current = null;
    setIncidents([]);
    setIncidentDetails({});
    setMemoriesByIncident({});
    setMemoryBankIdByIncident({});
    setLiveMemoryByIncident({});
    setMetrics(null);
    setLastComparison(null);
    setSelectedIncidentId("");
  }, []);

  const handleSessionExpired = useCallback(
    (message = "Your operator session expired or was revoked. Please sign in again.") => {
      authOperationIdRef.current += 1;
      clearStoredDemoSession();
      const previousAuthSource = userRef.current?.authSource;
      const previousUserId = userRef.current?.id;
      writePreferredOrgIdForUser(previousUserId, null);
      userRef.current = null;
      resetSessionData();
      setSessionExpired(true);
      setAuthError(message);
      setUser(null);

      if (previousAuthSource === "supabase") {
        const client = getSupabaseClient();
        if (client) {
          void client.auth.signOut({ scope: "local" }).catch(() => {});
        }
      }
    },
    [resetSessionData],
  );

  const handleProtectedError = useCallback(
    (error: unknown, fallbackMessage: string, epoch: number): boolean => {
      if (epoch !== sessionEpochRef.current) {
        return true;
      }
      if (error instanceof SentinelApiError && error.status === 401) {
        handleSessionExpired("Your operator session expired or was revoked. Please sign in again.");
        return true;
      }
      setActionError(error instanceof Error ? error.message : fallbackMessage);
      return false;
    },
    [handleSessionExpired],
  );

  const applyAuthenticatedProfile = useCallback(
    (nextProfile: AuthUserProfile) => {
      if (isSameAuthProfile(userRef.current, nextProfile)) {
        return;
      }
      sessionEpochRef.current += 1;
      refreshInFlightRef.current = null;
      userRef.current = nextProfile;
      setSessionExpired(false);
      setAuthError(null);
      setActionError(null);
      setUser(nextProfile);
    },
    [],
  );

  const applySupabaseSession = useCallback(
    async (
      client: NonNullable<ReturnType<typeof getSupabaseClient>>,
      session: Parameters<typeof sessionToProfile>[0],
      isCancelled?: () => boolean,
    ): Promise<boolean> => {
      const opId = ++authOperationIdRef.current;
      const baseProfile = sessionToProfile(session);
      const resolution = await resolveUserOrganizationDetailed(client, session.user.id);
      if (isCancelled?.() || opId !== authOperationIdRef.current) {
        return false;
      }
      if (resolution.status === "resolved" && resolution.organization) {
        const org = resolution.organization;
        setUserRole(org.role ?? null);
        setOrgContextStatus("resolved");
        setOrgContextMessage(null);
        setHindsightBankId(`sentinel-org-${org.organizationId}`);
        applyAuthenticatedProfile({
          ...baseProfile,
          organizationId: org.organizationId,
          organizationName: org.organizationName ?? baseProfile.organizationName,
        });
        return true;
      }

      // Never carry an unverified user_metadata.organization_id when membership lookup failed
      // or returned zero rows. The authoritative backend GET /api/v1/me call will confirm state.
      setUserRole(null);
      setOrgContextStatus(resolution.status);
      setOrgContextMessage(resolution.errorMessage);
      setHindsightBankId(null);
      applyAuthenticatedProfile({
        ...baseProfile,
        organizationId: "",
        organizationName:
          resolution.status === "missing_membership"
            ? "No organization membership"
            : "Organization unverified",
      });
      return true;
    },
    [applyAuthenticatedProfile],
  );

  useEffect(() => {
    const client = getSupabaseClient();
    if (!client) {
      setAuthLoading(false);
      return;
    }

    let mounted = true;
    client.auth
      .getSession()
      .then(async ({ data, error }) => {
        if (!mounted) return;
        if (error) {
          clearStoredDemoSession();
          resetSessionData();
          setUser(null);
          setAuthError(error.message);
        } else if (data.session) {
          clearStoredDemoSession();
          await applySupabaseSession(client, data.session, () => !mounted);
        } else {
          const demoProfile = readStoredDemoSession();
          setUser(demoProfile);
        }
        if (mounted) {
          setAuthLoading(false);
        }
      })
      .catch((err) => {
        if (!mounted) return;
        setAuthError(err instanceof Error ? err.message : "Failed to initialize auth session.");
        setAuthLoading(false);
      });

    const { data: listener } = client.auth.onAuthStateChange((_event, session) => {
      if (!mounted) return;
      if (session) {
        clearStoredDemoSession();
        void applySupabaseSession(client, session, () => !mounted);
      } else if (userRef.current?.authSource === "supabase") {
        userRef.current = null;
        resetSessionData();
        setUser(null);
      }
    });

    return () => {
      mounted = false;
      authOperationIdRef.current += 1;
      listener.subscription.unsubscribe();
    };
  }, [applySupabaseSession, resetSessionData]);

  const refreshDashboard = useCallback(async (targetOrgIdOverride?: string) => {
    if (!isAuthorizedSession(userRef.current, isDemoAuthAllowed())) {
      setLoadingData(false);
      return;
    }
    if (!targetOrgIdOverride && refreshInFlightRef.current) {
      return refreshInFlightRef.current;
    }

    const epoch = sessionEpochRef.current;
    const orgId =
      targetOrgIdOverride?.trim() || userRef.current?.organizationId?.trim() || undefined;
    setLoadingData(true);
    setActionError(null);

    const run = (async () => {
      try {
        const [healthSettled, contextSettled, listSettled, metricsSettled] =
          await Promise.allSettled([
            service.getHealth(),
            service.getAuthContext(),
            service.listIncidents(orgId ? { organization_id: orgId, limit: 50 } : { limit: 50 }),
            service.getMetrics(orgId),
          ]);
        if (
          epoch !== sessionEpochRef.current ||
          !isAuthorizedSession(userRef.current, isDemoAuthAllowed())
        ) {
          return;
        }

        const primaryErrors: unknown[] = [];
        let expiredHandled = false;
        let missingMembershipConfirmed = false;
        const collectError = (reason: unknown) => {
          if (reason instanceof SentinelApiError && reason.status === 401) {
            if (!expiredHandled) {
              expiredHandled = true;
              handleSessionExpired(
                "Your operator session expired or was revoked. Please sign in again.",
              );
            }
            return;
          }
          primaryErrors.push(reason);
        };

        if (healthSettled.status === "fulfilled") {
          setBackendHealth(healthSettled.value.data);
        } else {
          collectError(healthSettled.reason);
        }

        if (contextSettled.status === "fulfilled") {
          const ctxRes = contextSettled.value;
          const ctx = ctxRes.data;
          setOrganizations(ctx.organizations);
          if (ctx.membership_status === "resolved" && ctx.active_organization_id) {
            const activeUserId = userRef.current?.id;
            const preferredOrgId = readPreferredOrgIdForUser(activeUserId);
            const chosenMembership = resolveSelectedMembership(
              ctx.organizations,
              ctx.active_organization_id,
              preferredOrgId,
            );
            const selectedOrgId = chosenMembership?.organization_id ?? ctx.active_organization_id;
            const selectedOrgName =
              chosenMembership?.name ?? ctx.active_organization_name ?? undefined;
            const selectedRole = chosenMembership?.role ?? ctx.role ?? null;
            const selectedBankId =
              chosenMembership?.hindsight_bank_id ??
              ctx.hindsight_bank_id ??
              `sentinel-org-${selectedOrgId}`;

            const fetchedWrongOrg = hasOrgFetchMismatch(orgId, selectedOrgId);
            setUserRole(selectedRole);
            setOrgContextStatus("resolved");
            setOrgContextMessage(null);
            setHindsightBankId(selectedBankId);
            const activeProfile = userRef.current;
            if (fetchedWrongOrg) {
              // Parallel incidents/metrics targeted a stale org; discard them and let the
              // org-scoped effect immediately reload strictly for `selectedOrgId`.
              clearTenantCaches();
              lastDashboardKeyRef.current = "";
              if (activeProfile && activeProfile.authSource === "supabase") {
                const patchedProfile: AuthUserProfile = {
                  ...activeProfile,
                  organizationId: selectedOrgId,
                  organizationName: selectedOrgName ?? activeProfile.organizationName,
                };
                userRef.current = patchedProfile;
                setUser(patchedProfile);
              }
              return;
            }
            if (
              activeProfile &&
              activeProfile.authSource === "supabase" &&
              (activeProfile.organizationId !== selectedOrgId ||
                (selectedOrgName && activeProfile.organizationName !== selectedOrgName))
            ) {
              const patchedProfile: AuthUserProfile = {
                ...activeProfile,
                organizationId: selectedOrgId,
                organizationName: selectedOrgName ?? activeProfile.organizationName,
              };
              lastDashboardKeyRef.current = `${patchedProfile.id}:${patchedProfile.authSource}:${patchedProfile.organizationId}`;
              userRef.current = patchedProfile;
              setUser(patchedProfile);
            }
          } else {
            missingMembershipConfirmed = true;
            setOrganizations([]);
            setUserRole(null);
            setOrgContextStatus("missing_membership");
            setOrgContextMessage(
              ctx.message ??
                "Your account does not belong to any organization yet. Ask an administrator to add your user to organization_members.",
            );
            setHindsightBankId(null);
            const activeProfile = userRef.current;
            if (activeProfile && activeProfile.authSource === "supabase" && activeProfile.organizationId) {
              const clearedProfile: AuthUserProfile = {
                ...activeProfile,
                organizationId: "",
                organizationName: "No organization membership",
              };
              lastDashboardKeyRef.current = `${clearedProfile.id}:${clearedProfile.authSource}:`;
              userRef.current = clearedProfile;
              setUser(clearedProfile);
            }
          }
        } else if (isUnauthorizedError(contextSettled.reason)) {
          collectError(contextSettled.reason);
        }

        if (metricsSettled.status === "fulfilled") {
          const metricsRes = metricsSettled.value;
          setMetrics(metricsRes.data);
          const activeProfile = userRef.current;
          const resolvedMetricsOrgId = metricsRes.data.organization_id?.trim();
          if (
            activeProfile &&
            activeProfile.authSource === "supabase" &&
            !activeProfile.organizationId &&
            !missingMembershipConfirmed &&
            metricsRes.origin === "live_backend" &&
            isUuid(resolvedMetricsOrgId)
          ) {
            const patchedProfile: AuthUserProfile = {
              ...activeProfile,
              organizationId: resolvedMetricsOrgId,
            };
            lastDashboardKeyRef.current = `${patchedProfile.id}:${patchedProfile.authSource}:${patchedProfile.organizationId}`;
            userRef.current = patchedProfile;
            setUser(patchedProfile);
            setOrgContextStatus("resolved");
            setOrgContextMessage(null);
            setHindsightBankId(`sentinel-org-${resolvedMetricsOrgId}`);
          }
        } else if (
          !(
            missingMembershipConfirmed &&
            metricsSettled.reason instanceof SentinelApiError &&
            metricsSettled.reason.status === 403
          )
        ) {
          collectError(metricsSettled.reason);
        }

        if (expiredHandled) {
          return;
        }

        if (listSettled.status !== "fulfilled") {
          collectError(listSettled.reason);
          if (!expiredHandled && primaryErrors.length > 0) {
            handleProtectedError(primaryErrors[0], "Failed to load dashboard data.", epoch);
          }
          return;
        }

        const listRes = listSettled.value;
        setIncidents(listRes.data.items);

        // Compute origin and banner consistently across all dashboard endpoints so live and mock
        // states never display misleading mixed banners.
        const { origin: effectiveOrigin, statusBanner: nextBanner } =
          resolveDashboardOriginAndBanner(
            { origin: listRes.origin, fallbackWarning: listRes.fallbackWarning },
            [
              healthSettled.status === "fulfilled"
                ? {
                    origin: healthSettled.value.origin,
                    fallbackWarning: healthSettled.value.fallbackWarning,
                  }
                : { origin: null, fallbackWarning: null },
              metricsSettled.status === "fulfilled"
                ? {
                    origin: metricsSettled.value.origin,
                    fallbackWarning: metricsSettled.value.fallbackWarning,
                  }
                : { origin: null, fallbackWarning: null },
            ],
          );
        setDataOrigin(effectiveOrigin);
        setStatusBanner(nextBanner);

        const detailResults = await Promise.allSettled(
          listRes.data.items.slice(0, 12).map(async (item) => {
            const [detailSettled, memSettled] = await Promise.allSettled([
              service.getIncidentDetail(item.incident_id),
              service.getIncidentMemories(item.incident_id),
            ]);
            return {
              id: item.incident_id,
              detailSettled,
              memSettled,
            };
          }),
        );
        if (
          !mountedRef.current ||
          epoch !== sessionEpochRef.current ||
          !isAuthorizedSession(userRef.current, isDemoAuthAllowed())
        ) {
          return;
        }

        const nextDetailsPatch: Record<string, IncidentDetailResponse> = {};
        const nextMemoriesPatch: Record<string, MemoryReferenceItem[]> = {};
        const nextBankIdsPatch: Record<string, string> = {};
        const notFoundIds = new Set<string>();
        for (const entry of detailResults) {
          if (entry.status !== "fulfilled") continue;
          const { id, detailSettled, memSettled } = entry.value;
          if (
            (detailSettled.status === "rejected" && isUnauthorizedError(detailSettled.reason)) ||
            (memSettled.status === "rejected" && isUnauthorizedError(memSettled.reason))
          ) {
            handleSessionExpired(
              "Your operator session expired or was revoked. Please sign in again.",
            );
            return;
          }
          if (detailSettled.status === "rejected" && isNotFoundError(detailSettled.reason)) {
            notFoundIds.add(id);
          }
          if (memSettled.status === "rejected" && isNotFoundError(memSettled.reason)) {
            notFoundIds.add(id);
          }
          if (detailSettled.status === "fulfilled") {
            nextDetailsPatch[id] = detailSettled.value.data;
          }
          if (memSettled.status === "fulfilled") {
            nextMemoriesPatch[id] = memSettled.value.data.items;
            nextBankIdsPatch[id] = memSettled.value.data.bank_id;
          }
        }

        const activeIds = new Set(listRes.data.items.map((item) => item.incident_id));
        const pruneOptions = {
          activeIds,
          notFoundIds,
          hasCompleteIncidentList: listRes.data.total <= listRes.data.items.length,
        };
        setIncidentDetails((prev) =>
          pruneAndMergeIncidentCache(prev, nextDetailsPatch, pruneOptions),
        );
        setMemoriesByIncident((prev) =>
          pruneAndMergeIncidentCache(prev, nextMemoriesPatch, pruneOptions),
        );
        setMemoryBankIdByIncident((prev) =>
          pruneAndMergeIncidentCache(prev, nextBankIdsPatch, pruneOptions),
        );
        setLiveMemoryByIncident((prev) => pruneAndMergeIncidentCache(prev, {}, pruneOptions));

        const currentSelected = selectedIncidentIdRef.current;
        if (
          listRes.data.items.length > 0 &&
          (!currentSelected ||
            !listRes.data.items.some((item) => item.incident_id === currentSelected))
        ) {
          setSelectedIncidentId(listRes.data.items[0].incident_id);
        }

        if (primaryErrors.length > 0) {
          const message =
            primaryErrors[0] instanceof Error
              ? primaryErrors[0].message
              : "Some dashboard panels could not be refreshed.";
          setActionError(`Partial refresh warning: ${message}`);
        }
      } catch (error) {
        handleProtectedError(error, "Failed to load dashboard data.", epoch);
      } finally {
        refreshInFlightRef.current = null;
        if (epoch === sessionEpochRef.current) {
          setLoadingData(false);
        }
      }
    })();

    refreshInFlightRef.current = run;
    return run;
  }, [clearTenantCaches, handleProtectedError, handleSessionExpired, service]);

  const sessionAuthorized = shouldTriggerProtectedFetch({
    authLoading,
    user,
    demoAuthAllowed,
  });

  useEffect(() => {
    if (!sessionAuthorized) {
      lastDashboardKeyRef.current = "";
      if (!authLoading) {
        setLoadingData(false);
      }
      return;
    }
    const dashboardKey = `${user?.id ?? ""}:${user?.authSource ?? ""}:${user?.organizationId ?? ""}`;
    if (lastDashboardKeyRef.current === dashboardKey) {
      return;
    }
    lastDashboardKeyRef.current = dashboardKey;
    void refreshDashboard();
  }, [authLoading, refreshDashboard, sessionAuthorized, user?.id, user?.authSource, user?.organizationId]);

  const setAdapterMode = useCallback(
    (mode: AdapterMode) => {
      service.setMode(mode);
      setAdapterModeState(service.getMode());
    },
    [service],
  );

  const refreshIncidentMemories = useCallback(
    async (incidentId: string, refresh = false): Promise<IncidentMemoriesResponse | null> => {
      if (!isAuthorizedSession(userRef.current, isDemoAuthAllowed())) return null;
      const inflightKey = `${incidentId}:${refresh ? "1" : "0"}`;
      const existingPromise = memoryRefreshInFlightRef.current.get(inflightKey);
      if (existingPromise) {
        return existingPromise;
      }

      const epoch = sessionEpochRef.current;
      const promise = (async () => {
        try {
          const memRes = await service.getIncidentMemories(incidentId, refresh);
          if (!mountedRef.current || epoch !== sessionEpochRef.current) return null;
          setMemoriesByIncident((prev) => ({ ...prev, [incidentId]: memRes.data.items }));
          setMemoryBankIdByIncident((prev) => ({ ...prev, [incidentId]: memRes.data.bank_id }));
          if (refresh) {
            setLiveMemoryByIncident((prev) => ({ ...prev, [incidentId]: memRes.data }));
          }
          if (memRes.origin === "mock_adapter") {
            setDataOrigin("mock_adapter");
            if (memRes.fallbackWarning) {
              setStatusBanner(memRes.fallbackWarning);
            }
          }
          return memRes.data;
        } catch (error) {
          if (!mountedRef.current || epoch !== sessionEpochRef.current) return null;
          handleProtectedError(error, "Failed to retrieve Hindsight memory evidence.", epoch);
          return null;
        } finally {
          memoryRefreshInFlightRef.current.delete(inflightKey);
        }
      })();
      memoryRefreshInFlightRef.current.set(inflightKey, promise);
      return promise;
    },
    [handleProtectedError, service],
  );

  const loadIncidentDetail = useCallback(
    async (incidentId: string): Promise<IncidentDetailResponse | null> => {
      if (!isAuthorizedSession(userRef.current, isDemoAuthAllowed())) return null;
      const epoch = sessionEpochRef.current;
      try {
        const [detailSettled, memSettled] = await Promise.allSettled([
          service.getIncidentDetail(incidentId),
          service.getIncidentMemories(incidentId),
        ]);
        if (!mountedRef.current || epoch !== sessionEpochRef.current) return null;
        if (
          (memSettled.status === "rejected" && isUnauthorizedError(memSettled.reason)) ||
          (detailSettled.status === "rejected" && isUnauthorizedError(detailSettled.reason))
        ) {
          handleSessionExpired("Your operator session expired or was revoked. Please sign in again.");
          return null;
        }
        if (detailSettled.status === "rejected" && isNotFoundError(detailSettled.reason)) {
          setIncidentDetails((prev) => {
            if (!(incidentId in prev)) return prev;
            const next = { ...prev };
            delete next[incidentId];
            return next;
          });
          setMemoriesByIncident((prev) => {
            if (!(incidentId in prev)) return prev;
            const next = { ...prev };
            delete next[incidentId];
            return next;
          });
        }
        if (memSettled.status === "fulfilled") {
          setMemoriesByIncident((prev) => ({
            ...prev,
            [incidentId]: memSettled.value.data.items,
          }));
          setMemoryBankIdByIncident((prev) => ({
            ...prev,
            [incidentId]: memSettled.value.data.bank_id,
          }));
          if (memSettled.value.origin === "mock_adapter") {
            setDataOrigin("mock_adapter");
            if (memSettled.value.fallbackWarning) {
              setStatusBanner(memSettled.value.fallbackWarning);
            }
          }
        }
        if (detailSettled.status === "fulfilled") {
          setIncidentDetails((prev) => ({ ...prev, [incidentId]: detailSettled.value.data }));
          return detailSettled.value.data;
        }
        handleProtectedError(detailSettled.reason, "Failed to load incident details.", epoch);
        return null;
      } catch (error) {
        handleProtectedError(error, "Failed to load incident details.", epoch);
        return null;
      }
    },
    [handleProtectedError, handleSessionExpired, service],
  );

  const handleRealtimeEvent = useCallback(
    (event: IncidentRealtimeEvent) => {
      const activeUser = userRef.current;
      if (
        !mountedRef.current ||
        !activeUser ||
        activeUser.authSource !== "supabase" ||
        !activeUser.organizationId ||
        event.organization_id !== activeUser.organizationId
      ) {
        return;
      }

      setRealtimeLastEventAt(event.timestamp);
      setRealtimeEventCount((prev) => prev + 1);

      const p = event.payload;
      if (event.type === "incident.created" || event.type === "incident.updated") {
        setIncidents((prev) => {
          const existing = prev.find((item) => item.incident_id === event.incident_id);
          const merged: IncidentSummaryItem = {
            incident_id: event.incident_id,
            title: p.title ?? existing?.title ?? "Incident",
            service_name: p.service_name ?? existing?.service_name ?? "unknown",
            environment: p.environment ?? existing?.environment ?? "production",
            severity: p.severity ?? existing?.severity ?? "medium",
            status: p.status ?? existing?.status ?? "open",
            created_at: p.created_at ?? existing?.created_at ?? event.timestamp,
            updated_at: p.updated_at ?? event.timestamp,
          };
          const rest = prev.filter((item) => item.incident_id !== event.incident_id);
          return [merged, ...rest];
        });
        if (
          event.incident_id === selectedIncidentIdRef.current ||
          event.incident_id in incidentDetailsRef.current
        ) {
          void loadIncidentDetail(event.incident_id);
        }
        return;
      }

      if (event.type === "analysis.completed") {
        setIncidents((prev) =>
          prev.map((item) =>
            item.incident_id === event.incident_id
              ? {
                  ...item,
                  severity: p.severity ?? item.severity,
                  status: p.status ?? item.status,
                  updated_at: event.timestamp,
                }
              : item,
          ),
        );
        if (
          event.incident_id === selectedIncidentIdRef.current ||
          event.incident_id in incidentDetailsRef.current
        ) {
          void loadIncidentDetail(event.incident_id);
        }
      }
    },
    [loadIncidentDetail],
  );

  // Connect authenticated organization-scoped WebSocket when live Supabase session + org are ready.
  useEffect(() => {
    const canConnectWs =
      sessionAuthorized &&
      user?.authSource === "supabase" &&
      Boolean(user.accessToken) &&
      Boolean(user.organizationId) &&
      adapterMode !== "mock" &&
      dataOrigin !== "mock_adapter" &&
      Boolean(resolveApiBaseUrl());

    if (!canConnectWs || !user?.accessToken || !user.organizationId) {
      wsManagerRef.current?.disconnect();
      wsManagerRef.current = null;
      setRealtimeStatus(adapterMode === "mock" || dataOrigin === "mock_adapter" ? "disconnected" : "idle");
      return;
    }

    const manager = new IncidentWebSocketManager({
      apiBaseUrl: resolveApiBaseUrl(),
      organizationId: user.organizationId,
      accessToken: user.accessToken,
      onEvent: handleRealtimeEvent,
      onStatusChange: (status, errMsg) => {
        if (!mountedRef.current) return;
        setRealtimeStatus(status);
        setRealtimeError(errMsg ?? null);
      },
      onAuthRejected: () => {
        if (!mountedRef.current) return;
        // Re-check auth context via REST rather than aggressively logging out on transient WS race.
        void refreshDashboard();
      },
    });
    wsManagerRef.current = manager;
    manager.connect();

    return () => {
      if (wsManagerRef.current === manager) {
        wsManagerRef.current = null;
      }
      manager.disconnect();
    };
  }, [
    adapterMode,
    dataOrigin,
    handleRealtimeEvent,
    refreshDashboard,
    sessionAuthorized,
    user?.accessToken,
    user?.authSource,
    user?.organizationId,
  ]);

  // REST polling fallback whenever authenticated in live mode and WebSocket is not connected.
  useEffect(() => {
    const shouldPoll =
      sessionAuthorized &&
      user?.authSource === "supabase" &&
      Boolean(user.organizationId) &&
      adapterMode !== "mock" &&
      (realtimeStatus === "fallback_polling" || realtimeStatus === "reconnecting");
    if (!shouldPoll) return;

    const timer = window.setInterval(() => {
      if (typeof document !== "undefined" && document.hidden) return;
      void refreshDashboard();
    }, DEFAULT_REST_FALLBACK_POLL_MS);

    return () => {
      window.clearInterval(timer);
    };
  }, [adapterMode, realtimeStatus, refreshDashboard, sessionAuthorized, user?.authSource, user?.organizationId]);

  const createIncident = useCallback(
    async (
      payload: Omit<CreateIncidentRequest, "organization_id">,
      options?: { idempotencyKey?: string },
    ): Promise<IncidentDetailResponse | null> => {
      if (!isAuthorizedSession(userRef.current, isDemoAuthAllowed())) return null;
      const epoch = sessionEpochRef.current;
      const resolvedOrgId =
        userRef.current?.organizationId?.trim() ||
        (userRef.current?.authSource === "demo_local" ? DEFAULT_DEMO_ORG_ID : "");
      if (!resolvedOrgId) {
        setActionError("Unable to determine your organization ID. Refresh your session and try again.");
        return null;
      }
      setActionLoading(true);
      setActionError(null);
      try {
        const createdRes = await service.createIncident(
          {
            ...payload,
            organization_id: resolvedOrgId,
          },
          options,
        );
        if (epoch !== sessionEpochRef.current) return null;
        const created = createdRes.data;
        const fallbackDetail: IncidentDetailResponse = {
          ...created,
          latest_analysis: null,
          feedback_history: [],
        };
        setDataOrigin(createdRes.origin);
        setStatusBanner(createdRes.fallbackWarning);
        setSelectedIncidentId(created.incident_id);
        setIncidentDetails((prev) => ({ ...prev, [created.incident_id]: fallbackDetail }));
        setIncidents((prev) => {
          const summary: IncidentSummaryItem = {
            incident_id: created.incident_id,
            title: created.title,
            service_name: created.service_name,
            environment: created.environment,
            severity: created.classified_severity ?? created.reported_severity ?? "medium",
            status: created.status,
            created_at: created.created_at,
            updated_at: created.updated_at,
          };
          return [summary, ...prev.filter((item) => item.incident_id !== created.incident_id)];
        });
        // Single non-fatal background dashboard sync (includes newly created detail at index 0).
        void refreshDashboard();
        return fallbackDetail;
      } catch (error) {
        handleProtectedError(error, "Failed to create incident.", epoch);
        return null;
      } finally {
        if (epoch === sessionEpochRef.current) setActionLoading(false);
      }
    },
    [handleProtectedError, refreshDashboard, service],
  );

  const runAnalysis = useCallback(
    async (
      incidentId: string,
      payload: AnalyzeIncidentRequest,
    ): Promise<IncidentAnalysisResponse | null> => {
      if (!isAuthorizedSession(userRef.current, isDemoAuthAllowed())) return null;
      const epoch = sessionEpochRef.current;
      setActionLoading(true);
      setActionError(null);
      try {
        const res = await service.analyzeIncident(incidentId, payload);
        if (epoch !== sessionEpochRef.current) return null;
        setDataOrigin(res.origin);
        setStatusBanner(res.fallbackWarning);
        setIncidentDetails((prev) => {
          const existing = prev[incidentId];
          if (!existing) return prev;
          return {
            ...prev,
            [incidentId]: {
              ...existing,
              classified_severity:
                res.data.analysis_status !== "failed"
                  ? res.data.severity
                  : existing.classified_severity,
              status:
                res.data.analysis_status !== "failed" && existing.status === "open"
                  ? "investigating"
                  : existing.status,
              latest_analysis: res.data,
            },
          };
        });
        const inTopTwelve = incidentsRef.current
          .slice(0, 12)
          .some((item) => item.incident_id === incidentId);
        if (inTopTwelve) {
          void refreshDashboard();
        } else {
          void loadIncidentDetail(incidentId);
        }
        return epoch === sessionEpochRef.current ? res.data : null;
      } catch (error) {
        handleProtectedError(error, "Incident analysis failed.", epoch);
        return null;
      } finally {
        if (epoch === sessionEpochRef.current) setActionLoading(false);
      }
    },
    [handleProtectedError, loadIncidentDetail, refreshDashboard, service],
  );

  const processUserMessage = useCallback(
    async (
      payload: MessageProcessRequest,
      options?: { idempotencyKey?: string },
    ): Promise<MessageProcessResponse | null> => {
      if (!isAuthorizedSession(userRef.current, isDemoAuthAllowed())) return null;
      const epoch = sessionEpochRef.current;
      const resolvedOrgId =
        userRef.current?.organizationId?.trim() ||
        (userRef.current?.authSource === "demo_local" ? DEFAULT_DEMO_ORG_ID : "") ||
        undefined;
      setActionLoading(true);
      setActionError(null);
      try {
        const res = await service.processMessage(
          {
            ...payload,
            organization_id: payload.organization_id ?? resolvedOrgId,
          },
          options,
        );
        if (epoch !== sessionEpochRef.current) return null;
        setDataOrigin(res.origin);
        setStatusBanner(res.fallbackWarning);

        const data = res.data;
        if (data.hindsight_bank_id) {
          setHindsightBankId(data.hindsight_bank_id);
        }
        if (data.organization_id && userRef.current?.authSource === "supabase" && !userRef.current.organizationId) {
          const patched: AuthUserProfile = {
            ...userRef.current,
            organizationId: data.organization_id,
          };
          userRef.current = patched;
          setUser(patched);
          setOrgContextStatus("resolved");
          setOrgContextMessage(null);
        }

        if (data.incident) {
          const inc = data.incident;
          setSelectedIncidentId(inc.incident_id);
          setIncidentDetails((prev) => {
            const existing = prev[inc.incident_id];
            return {
              ...prev,
              [inc.incident_id]: {
                ...inc,
                latest_analysis: data.analysis ?? existing?.latest_analysis ?? null,
                feedback_history: existing?.feedback_history ?? [],
              },
            };
          });
          setIncidents((prev) => {
            const summary: IncidentSummaryItem = {
              incident_id: inc.incident_id,
              title: inc.title,
              service_name: inc.service_name,
              environment: inc.environment,
              severity: inc.classified_severity ?? inc.reported_severity ?? "medium",
              status: inc.status,
              created_at: inc.created_at,
              updated_at: inc.updated_at,
            };
            return [summary, ...prev.filter((item) => item.incident_id !== inc.incident_id)];
          });
          if (data.incident_created || data.groq_called) {
            void refreshDashboard();
          }
        }
        return data;
      } catch (error) {
        handleProtectedError(error, "Failed to process message.", epoch);
        return null;
      } finally {
        if (epoch === sessionEpochRef.current) setActionLoading(false);
      }
    },
    [handleProtectedError, refreshDashboard, service],
  );

  const runComparison = useCallback(
    async (incidentId: string, includeReflect: boolean): Promise<DemoCompareResponse | null> => {
      if (!isAuthorizedSession(userRef.current, isDemoAuthAllowed())) return null;
      const epoch = sessionEpochRef.current;
      setActionLoading(true);
      setActionError(null);
      try {
        const res = await service.compareDemo({
          incident_id: incidentId,
          include_reflect: includeReflect,
        });
        if (epoch !== sessionEpochRef.current) return null;
        setDataOrigin(res.origin);
        setStatusBanner(res.fallbackWarning);
        setLastComparison(res.data);
        return res.data;
      } catch (error) {
        handleProtectedError(error, "Memory comparison failed.", epoch);
        return null;
      } finally {
        if (epoch === sessionEpochRef.current) setActionLoading(false);
      }
    },
    [handleProtectedError, service],
  );

  const submitFeedback = useCallback(
    async (
      incidentId: string,
      payload: SubmitFeedbackRequest,
    ): Promise<SubmitFeedbackResponse | null> => {
      if (!isAuthorizedSession(userRef.current, isDemoAuthAllowed())) return null;
      const epoch = sessionEpochRef.current;
      setActionLoading(true);
      setActionError(null);
      try {
        const res = await service.submitFeedback(incidentId, payload);
        if (epoch !== sessionEpochRef.current) return null;
        setDataOrigin(res.origin);
        setStatusBanner(res.fallbackWarning);
        // Optimistically update feedback_history & status before background reconciliation.
        const isVerifiedResolution =
          payload.outcome === "resolved" &&
          Boolean(payload.confirmed_root_cause?.trim() || payload.successful_fix?.trim());
        setIncidentDetails((prev) => {
          const existing = prev[incidentId];
          if (!existing) return prev;
          const optimisticRecord = {
            feedback_id: res.data.feedback_id,
            analysis_id: payload.analysis_id ?? null,
            incident_id: incidentId,
            outcome: res.data.outcome,
            confirmed_root_cause: payload.confirmed_root_cause ?? null,
            successful_fix: payload.successful_fix ?? null,
            failed_fixes: [...payload.failed_fixes],
            recommendation_helpful: payload.recommendation_helpful,
            engineer_notes: payload.engineer_notes ?? null,
            retained_in_memory: res.data.memory_retained,
            memory_reference_id: res.data.memory_reference_id,
            created_at: res.data.created_at,
          };
          const deduped = existing.feedback_history.filter(
            (fb) => fb.feedback_id !== res.data.feedback_id,
          );
          return {
            ...prev,
            [incidentId]: {
              ...existing,
              status: isVerifiedResolution ? "resolved" : existing.status,
              feedback_history: [...deduped, optimisticRecord],
            },
          };
        });
        // Single non-fatal background sync (avoid redundant overlapping detail + dashboard calls).
        const inTopTwelve = incidentsRef.current
          .slice(0, 12)
          .some((item) => item.incident_id === incidentId);
        if (inTopTwelve) {
          void refreshDashboard();
        } else {
          void loadIncidentDetail(incidentId);
        }
        return epoch === sessionEpochRef.current ? res.data : null;
      } catch (error) {
        handleProtectedError(error, "Failed to submit feedback.", epoch);
        return null;
      } finally {
        if (epoch === sessionEpochRef.current) setActionLoading(false);
      }
    },
    [handleProtectedError, loadIncidentDetail, refreshDashboard, service],
  );

  const signInWithEmail = useCallback(
    async (email: string, password: string): Promise<boolean> => {
      setAuthError(null);
      setSessionExpired(false);
      const client = getSupabaseClient();
      if (!client) {
        setAuthError("Supabase public keys are not configured in frontend/.env.");
        return false;
      }
      const { data, error } = await client.auth.signInWithPassword({ email, password });
      if (error) {
        setAuthError(error.message);
        return false;
      }
      if (data.session) {
        clearStoredDemoSession();
        return applySupabaseSession(client, data.session);
      }
      return false;
    },
    [applySupabaseSession],
  );

  const signUpWithEmail = useCallback(
    async (
      email: string,
      password: string,
      fullName: string,
      organizationName?: string,
      joinDemoOrg?: boolean,
      inviteToken?: string,
    ): Promise<boolean> => {
      setAuthError(null);
      setSessionExpired(false);
      const client = getSupabaseClient();
      if (!client) {
        setAuthError("Supabase public keys are not configured in frontend/.env.");
        return false;
      }
      const metadata = buildSignUpMetadata({
        fullName,
        organizationName,
        joinDemoOrg,
        inviteToken,
      });
      const { data, error } = await client.auth.signUp({
        email,
        password,
        options: {
          data: metadata,
        },
      });
      if (error) {
        setAuthError(error.message);
        return false;
      }
      if (data.session) {
        clearStoredDemoSession();
        return applySupabaseSession(client, data.session);
      }
      setAuthError("Check your email inbox to confirm your Supabase account.");
      return false;
    },
    [applySupabaseSession],
  );

  const continueInDemoMode = useCallback(
    (email = "nikhil@sentinel-ops.local", roleLabel = "Demo Operator"): boolean => {
      if (!isDemoAuthAllowed()) {
        setAuthError("Local demo authentication is disabled in production or restricted builds.");
        return false;
      }
      authOperationIdRef.current += 1;
      const demoProfile = createDemoOperatorProfile(email, roleLabel);
      writeStoredDemoSession(demoProfile);
      setUserRole("owner");
      setOrgContextStatus("resolved");
      setOrgContextMessage(null);
      setHindsightBankId(`sentinel-org-${demoProfile.organizationId}`);
      applyAuthenticatedProfile(demoProfile);
      setSelectedIncidentId(INCIDENT_B_ID);
      return true;
    },
    [applyAuthenticatedProfile],
  );

  const signOut = useCallback(async () => {
    authOperationIdRef.current += 1;
    clearStoredDemoSession();
    writePreferredOrgIdForUser(userRef.current?.id, null);
    const client = getSupabaseClient();
    if (client) {
      try {
        await client.auth.signOut();
      } catch {
        // Always complete local state teardown even if network signOut fails
      }
    }
    userRef.current = null;
    resetSessionData();
    setSessionExpired(false);
    setAuthError(null);
    setUser(null);
    setActivePage("auth");
  }, [resetSessionData, setActivePage]);

  const switchOrganization = useCallback(
    (organizationId: string) => {
      const target = organizationsRef.current.find((o) => o.organization_id === organizationId);
      const activeProfile = userRef.current;
      if (!target || !activeProfile || activeProfile.organizationId === target.organization_id) {
        return;
      }
      // Preference hint scoped to user.id — backend independently enforces membership on every request.
      writePreferredOrgIdForUser(activeProfile.id, target.organization_id);
      sessionEpochRef.current += 1;
      lastDashboardKeyRef.current = "";
      refreshInFlightRef.current = null;
      clearTenantCaches();
      setActionError(null);
      setUserRole(target.role);
      setOrgContextStatus("resolved");
      setOrgContextMessage(null);
      setHindsightBankId(target.hindsight_bank_id);
      const updatedProfile: AuthUserProfile = {
        ...activeProfile,
        organizationId: target.organization_id,
        organizationName: target.name ?? activeProfile.organizationName,
      };
      userRef.current = updatedProfile;
      setUser(updatedProfile);
    },
    [clearTenantCaches],
  );

  const listOrganizationMembers = useCallback(
    async (organizationId?: string): Promise<OrganizationMembersResponse | null> => {
      const targetOrgId = organizationId?.trim() || userRef.current?.organizationId?.trim();
      if (!targetOrgId) return null;
      const epoch = sessionEpochRef.current;
      try {
        const res = await service.listOrganizationMembers(targetOrgId);
        if (epoch !== sessionEpochRef.current) return null;
        return res.data;
      } catch (err) {
        handleProtectedError(err, "Failed to load organization members.", epoch);
        return null;
      }
    },
    [handleProtectedError, service],
  );

  const listInvitations = useCallback(
    async (organizationId?: string): Promise<OrganizationInvitationsResponse | null> => {
      const targetOrgId = organizationId?.trim() || userRef.current?.organizationId?.trim();
      if (!targetOrgId) return null;
      const epoch = sessionEpochRef.current;
      try {
        const res = await service.listInvitations(targetOrgId);
        if (epoch !== sessionEpochRef.current) return null;
        return res.data;
      } catch (err) {
        handleProtectedError(err, "Failed to load pending invitations.", epoch);
        return null;
      }
    },
    [handleProtectedError, service],
  );

  const createInvitation = useCallback(
    async (
      payload: CreateInvitationRequest,
      organizationId?: string,
    ): Promise<CreateInvitationResponse | null> => {
      const targetOrgId = organizationId?.trim() || userRef.current?.organizationId?.trim();
      if (!targetOrgId) {
        setActionError("No active organization selected.");
        return null;
      }
      const epoch = sessionEpochRef.current;
      setActionLoading(true);
      setActionError(null);
      try {
        const res = await service.createInvitation(targetOrgId, payload);
        if (epoch !== sessionEpochRef.current) return null;
        return res.data;
      } catch (err) {
        handleProtectedError(err, "Failed to create invitation.", epoch);
        return null;
      } finally {
        if (epoch === sessionEpochRef.current) setActionLoading(false);
      }
    },
    [handleProtectedError, service],
  );

  const revokeInvitation = useCallback(
    async (
      invitationId: string,
      organizationId?: string,
    ): Promise<OrganizationInvitationItem | null> => {
      const targetOrgId = organizationId?.trim() || userRef.current?.organizationId?.trim();
      if (!targetOrgId) return null;
      const epoch = sessionEpochRef.current;
      setActionLoading(true);
      setActionError(null);
      try {
        const res = await service.revokeInvitation(targetOrgId, invitationId);
        if (epoch !== sessionEpochRef.current) return null;
        return res.data;
      } catch (err) {
        handleProtectedError(err, "Failed to revoke invitation.", epoch);
        return null;
      } finally {
        if (epoch === sessionEpochRef.current) setActionLoading(false);
      }
    },
    [handleProtectedError, service],
  );

  const acceptInvitation = useCallback(
    async (token: string): Promise<AcceptInvitationResponse | null> => {
      const epoch = sessionEpochRef.current;
      setActionLoading(true);
      setActionError(null);
      try {
        const res = await service.acceptInvitation(token);
        if (epoch !== sessionEpochRef.current) return null;
        const activeProfile = userRef.current;
        writePreferredOrgIdForUser(activeProfile?.id, res.data.organization_id);
        clearTenantCaches();
        lastDashboardKeyRef.current = "";
        refreshInFlightRef.current = null;
        if (activeProfile) {
          const updatedProfile: AuthUserProfile = {
            ...activeProfile,
            organizationId: res.data.organization_id,
            organizationName: res.data.organization_name ?? activeProfile.organizationName,
          };
          userRef.current = updatedProfile;
          setUser(updatedProfile);
        }
        setUserRole(res.data.role);
        setOrgContextStatus("resolved");
        setOrgContextMessage(null);
        setHindsightBankId(res.data.hindsight_bank_id);
        await refreshDashboard(res.data.organization_id);
        return res.data;
      } catch (err) {
        handleProtectedError(err, "Failed to accept invitation.", epoch);
        return null;
      } finally {
        if (epoch === sessionEpochRef.current) setActionLoading(false);
      }
    },
    [clearTenantCaches, handleProtectedError, refreshDashboard, service],
  );

  const updateMemberRole = useCallback(
    async (
      memberUserId: string,
      role: InviteableRole,
      organizationId?: string,
    ): Promise<UpdateMemberRoleResponse | null> => {
      const targetOrgId = organizationId?.trim() || userRef.current?.organizationId?.trim();
      if (!targetOrgId) return null;
      const epoch = sessionEpochRef.current;
      setActionLoading(true);
      setActionError(null);
      try {
        const res = await service.updateMemberRole(targetOrgId, memberUserId, { role });
        if (epoch !== sessionEpochRef.current) return null;
        return res.data;
      } catch (err) {
        handleProtectedError(err, "Failed to update member role.", epoch);
        return null;
      } finally {
        if (epoch === sessionEpochRef.current) setActionLoading(false);
      }
    },
    [handleProtectedError, service],
  );

  const removeMember = useCallback(
    async (
      memberUserId: string,
      organizationId?: string,
    ): Promise<RemoveMemberResponse | null> => {
      const targetOrgId = organizationId?.trim() || userRef.current?.organizationId?.trim();
      if (!targetOrgId) return null;
      const epoch = sessionEpochRef.current;
      setActionLoading(true);
      setActionError(null);
      try {
        const res = await service.removeMember(targetOrgId, memberUserId);
        if (epoch !== sessionEpochRef.current) return null;
        return res.data;
      } catch (err) {
        handleProtectedError(err, "Failed to remove member.", epoch);
        return null;
      } finally {
        if (epoch === sessionEpochRef.current) setActionLoading(false);
      }
    },
    [handleProtectedError, service],
  );

  const createPersonalWorkspace = useCallback(
    async (name?: string): Promise<OrganizationMembershipItem | null> => {
      const epoch = sessionEpochRef.current;
      setActionLoading(true);
      setActionError(null);
      try {
        const res = await service.createPersonalWorkspace(name);
        if (epoch !== sessionEpochRef.current) return null;
        const activeProfile = userRef.current;
        writePreferredOrgIdForUser(activeProfile?.id, res.data.organization_id);
        clearTenantCaches();
        lastDashboardKeyRef.current = "";
        refreshInFlightRef.current = null;
        if (activeProfile) {
          const updatedProfile: AuthUserProfile = {
            ...activeProfile,
            organizationId: res.data.organization_id,
            organizationName: res.data.name ?? activeProfile.organizationName,
          };
          userRef.current = updatedProfile;
          setUser(updatedProfile);
        }
        setOrganizations([res.data]);
        setUserRole(res.data.role);
        setOrgContextStatus("resolved");
        setOrgContextMessage(null);
        setHindsightBankId(res.data.hindsight_bank_id);
        await refreshDashboard(res.data.organization_id);
        return res.data;
      } catch (err) {
        handleProtectedError(err, "Failed to create personal workspace.", epoch);
        return null;
      } finally {
        if (epoch === sessionEpochRef.current) setActionLoading(false);
      }
    },
    [clearTenantCaches, handleProtectedError, refreshDashboard, service],
  );

  const getOrganizationMemoryStatus = useCallback(
    async (organizationId?: string): Promise<OrganizationMemoryStatusFetchResult> => {
      const targetOrgId = organizationId?.trim() || userRef.current?.organizationId?.trim();
      if (!targetOrgId) return { kind: "error" };
      const epoch = sessionEpochRef.current;
      try {
        const res = await service.getOrganizationMemoryStatus(targetOrgId);
        if (epoch !== sessionEpochRef.current) return { kind: "unauthorized" };
        return { kind: "ok", data: res.data };
      } catch (err) {
        if (epoch !== sessionEpochRef.current) return { kind: "unauthorized" };
        const errorKind = classifyMemoryStatusError(err);
        if (errorKind === "unauthorized") {
          handleSessionExpired(
            "Your operator session expired or was revoked. Please sign in again.",
          );
        }
        return { kind: errorKind };
      }
    },
    [handleSessionExpired, service],
  );

  const resetMockDemo = useCallback(async () => {
    if (!isAuthorizedSession(userRef.current, isDemoAuthAllowed())) return;
    service.mockClient.reset();
    setLastComparison(null);
    await refreshDashboard();
  }, [refreshDashboard, service]);

  return (
    <SentinelContext.Provider
      value={{
        activePage,
        setActivePage,
        user,
        userRole,
        organizations,
        switchOrganization,
        orgContextStatus,
        orgContextMessage,
        hindsightBankId,
        realtimeStatus,
        realtimeLastEventAt,
        realtimeEventCount,
        realtimeError,
        authLoading,
        authError,
        sessionExpired,
        signInWithEmail,
        signUpWithEmail,
        continueInDemoMode,
        signOut,
        adapterMode,
        setAdapterMode,
        dataOrigin,
        backendHealth,
        statusBanner,
        incidents,
        incidentDetails,
        memoriesByIncident,
        memoryBankIdByIncident,
        liveMemoryByIncident,
        metrics,
        selectedIncidentId,
        setSelectedIncidentId,
        lastComparison,
        loadingData,
        actionLoading,
        actionError,
        clearActionError: () => setActionError(null),
        refreshDashboard,
        loadIncidentDetail,
        refreshIncidentMemories,
        createIncident,
        runAnalysis,
        processUserMessage,
        runComparison,
        submitFeedback,
        listOrganizationMembers,
        listInvitations,
        createInvitation,
        revokeInvitation,
        acceptInvitation,
        updateMemberRole,
        removeMember,
        createPersonalWorkspace,
        getOrganizationMemoryStatus,
        resetMockDemo,
      }}
    >
      {children}
    </SentinelContext.Provider>
  );
}
