-- SENTINEL AI — Incidents Forensic Column Grant Hardening Proposal (0005)
-- Addresses M-01: Prevent ordinary authenticated organization members from
-- reading forensic-preserving `incidents.description` and `incidents.error_logs`
-- directly via Supabase PostgREST, which would otherwise bypass FastAPI's
-- role-aware `sanitize_incident_for_role` redaction boundary.
--
-- Architecture Impact:
--   - All frontend incident views read/write incidents exclusively through the
--     authenticated FastAPI backend (verified via repo scan: only
--     `organization_members` is queried directly by the browser Supabase client).
--   - FastAPI (`service_role`) continues serving owners/admins forensic fields
--     and ordinary members `redact_for_external` views without breaking forensic
--     investigation workflows.
--   - Direct PostgREST `authenticated` callers must NOT use `select=*` on
--     `public.incidents` once applied; they must explicitly select the allowed
--     non-forensic summary columns below.
--
-- Non-destructive & idempotent. Review carefully and obtain explicit approval
-- before applying to any Supabase project.

revoke select on table public.incidents from authenticated;

grant select (
    id,
    organization_id,
    created_by,
    title,
    service_name,
    environment,
    reported_severity,
    classified_severity,
    status,
    metadata,
    created_at,
    updated_at
) on table public.incidents to authenticated;
