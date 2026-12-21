import { isUuid } from "@/lib/supabase";
import type { OrganizationMembershipItem } from "@/types/api";

const LEGACY_ACTIVE_ORG_PREF_KEY = "sentinel.active_org_id.v1";

export function activeOrgPrefKeyForUser(userId: string): string {
  return `${LEGACY_ACTIVE_ORG_PREF_KEY}.${userId.trim()}`;
}

export function readPreferredOrgIdForUser(userId?: string | null): string | null {
  try {
    if (!userId?.trim()) return null;
    const raw = window.localStorage.getItem(activeOrgPrefKeyForUser(userId))?.trim();
    return raw && isUuid(raw) ? raw : null;
  } catch {
    return null;
  }
}

export function writePreferredOrgIdForUser(
  userId: string | null | undefined,
  orgId: string | null,
): void {
  try {
    // Always remove legacy unscoped preference key so org UUIDs never linger globally.
    window.localStorage.removeItem(LEGACY_ACTIVE_ORG_PREF_KEY);
    if (!userId?.trim()) return;
    const key = activeOrgPrefKeyForUser(userId);
    if (orgId && isUuid(orgId)) {
      window.localStorage.setItem(key, orgId);
    } else {
      window.localStorage.removeItem(key);
    }
  } catch {
    // ignore storage errors
  }
}

export function resolveSelectedMembership(
  organizations: OrganizationMembershipItem[],
  activeOrganizationId: string,
  preferredOrgId: string | null,
): OrganizationMembershipItem | null {
  if (organizations.length === 0) return null;
  return (
    (preferredOrgId
      ? organizations.find((o) => o.organization_id === preferredOrgId)
      : undefined) ??
    organizations.find((o) => o.organization_id === activeOrganizationId) ??
    organizations[0] ??
    null
  );
}

/**
 * Return true when parallel incidents/metrics fetches targeted a different org than the
 * resolved active organization — in which case those responses MUST be discarded and
 * tenant state cleared before re-fetching for ``selectedOrgId``.
 */
export function hasOrgFetchMismatch(
  requestedOrgId: string | undefined,
  selectedOrgId: string,
): boolean {
  if (!requestedOrgId?.trim()) {
    return false;
  }
  return requestedOrgId.trim() !== selectedOrgId.trim();
}
