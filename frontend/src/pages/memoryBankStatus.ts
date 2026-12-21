import { SentinelApiError } from "@/services/apiClient";
import type {
  OrganizationMemoryStatusFetchResult,
  OrganizationMemoryStatusResponse,
} from "@/types/api";

export type MemoryBankStatusTone = "info" | "warning" | "error" | "success";
export type MemoryBankStatusFetchError = "forbidden" | "unauthorized" | "error" | null;

export interface MemoryBankStatusPresentation {
  label: string;
  tone: MemoryBankStatusTone;
  detail: string;
}

export interface MemoryBankStatusState {
  activeOrgId: string;
  status: OrganizationMemoryStatusResponse | null;
  loading: boolean;
  fetchError: MemoryBankStatusFetchError;
}

export function expectedOrgBankId(organizationId: string): string {
  const cleaned = organizationId.trim();
  return cleaned ? `sentinel-org-${cleaned}` : "";
}

export function isBankStatusForOrganization(
  status: OrganizationMemoryStatusResponse | null,
  activeOrgId: string,
): status is OrganizationMemoryStatusResponse {
  const expected = expectedOrgBankId(activeOrgId);
  return Boolean(status && expected && status.bank_id === expected);
}

export function classifyMemoryStatusError(err: unknown): "unauthorized" | "forbidden" | "error" {
  if (err instanceof SentinelApiError) {
    if (err.status === 401) return "unauthorized";
    if (err.status === 403) return "forbidden";
  }
  return "error";
}

export function createMemoryBankStatusState(activeOrgId = ""): MemoryBankStatusState {
  return {
    activeOrgId: activeOrgId.trim(),
    status: null,
    loading: false,
    fetchError: null,
  };
}

export function createMemoryBankStatusController(
  onStateChange: (state: MemoryBankStatusState) => void,
) {
  let reqId = 0;
  let current: MemoryBankStatusState = createMemoryBankStatusState();

  const emit = (next: MemoryBankStatusState) => {
    current = next;
    onStateChange(next);
  };

  const cancel = () => {
    reqId += 1;
  };

  const load = async (
    organizationId: string,
    orgContextStatus: string,
    fetcher: (orgId: string) => Promise<OrganizationMemoryStatusFetchResult>,
  ): Promise<void> => {
    const trimmedOrgId = organizationId.trim();
    if (!trimmedOrgId || orgContextStatus !== "resolved") {
      reqId += 1;
      emit(createMemoryBankStatusState(trimmedOrgId));
      return;
    }

    const thisReqId = ++reqId;
    const preservedStatus = isBankStatusForOrganization(current.status, trimmedOrgId)
      ? current.status
      : null;

    emit({
      activeOrgId: trimmedOrgId,
      status: preservedStatus,
      loading: true,
      fetchError: null,
    });

    try {
      const outcome = await fetcher(trimmedOrgId);
      if (thisReqId !== reqId) return;

      if (outcome.kind === "ok") {
        if (!isBankStatusForOrganization(outcome.data, trimmedOrgId)) {
          emit({
            activeOrgId: trimmedOrgId,
            status: null,
            loading: false,
            fetchError: "error",
          });
          return;
        }
        emit({
          activeOrgId: trimmedOrgId,
          status: outcome.data,
          loading: false,
          fetchError: null,
        });
        return;
      }

      emit({
        activeOrgId: trimmedOrgId,
        status: null,
        loading: false,
        fetchError: outcome.kind,
      });
    } catch {
      if (thisReqId !== reqId) return;
      emit({
        activeOrgId: trimmedOrgId,
        status: null,
        loading: false,
        fetchError: "error",
      });
    }
  };

  return {
    load,
    cancel,
    getState: () => current,
  };
}

export function getMemoryBankStatusPresentation(params: {
  hasOrganization: boolean;
  loading: boolean;
  status: OrganizationMemoryStatusResponse | null;
  fetchError: MemoryBankStatusFetchError;
  healthHindsightConfigured: boolean | null;
}): MemoryBankStatusPresentation {
  const { hasOrganization, loading, status, fetchError, healthHindsightConfigured } = params;

  if (status && !status.provider_key_configured) {
    return {
      label: "Not configured",
      tone: "warning",
      detail: "The Hindsight API key is not configured on the backend.",
    };
  }

  if (!status && healthHindsightConfigured === false) {
    return {
      label: "Not configured",
      tone: "warning",
      detail: "The Hindsight API key is not configured on the backend.",
    };
  }

  if (!hasOrganization) {
    return {
      label:
        healthHindsightConfigured === true
          ? "API key configured, bank status not verified"
          : "Bank status not verified",
      tone: "warning",
      detail: "A verified organization membership is required before checking tenant bank status.",
    };
  }

  if (fetchError === "forbidden") {
    return {
      label: "Access denied",
      tone: "error",
      detail:
        "You do not have permission to view this organization's Hindsight bank status. Verify your organization membership.",
    };
  }

  if (fetchError === "unauthorized") {
    return {
      label: "Session expired",
      tone: "error",
      detail: "Your operator session expired or was revoked. Please sign in again.",
    };
  }

  if (loading && !status) {
    return {
      label: "Checking tenant bank status...",
      tone: "info",
      detail: "Querying the backend for read-only bank existence status.",
    };
  }

  if (status) {
    if (status.bank_exists === true) {
      return {
        label: "Tenant bank provisioned",
        tone: "success",
        detail: "Verified read-only against Hindsight Cloud (cached for 60 seconds).",
      };
    }
    if (status.bank_exists === false) {
      return {
        label: "Tenant bank not initialized",
        tone: "warning",
        detail:
          "No Hindsight bank exists yet for this organization. It initializes on first verified feedback retention.",
      };
    }
    return {
      label: "API key configured, bank status not verified",
      tone: "warning",
      detail: "Hindsight Cloud could not confirm whether this organization's bank exists.",
    };
  }

  if (fetchError === "error") {
    return {
      label:
        healthHindsightConfigured === true
          ? "API key configured, bank status not verified"
          : "Bank status not verified",
      tone: "warning",
      detail: "Unable to reach the bank-status endpoint. Retry to verify Hindsight bank existence.",
    };
  }

  return {
    label:
      healthHindsightConfigured === true
        ? "API key configured, bank status not verified"
        : "Bank status not verified",
    tone: "info",
    detail:
      healthHindsightConfigured === true
        ? "Provider API key presence alone does not verify that this tenant bank is provisioned."
        : "Provider configuration and tenant bank provisioning have not yet been verified.",
  };
}
