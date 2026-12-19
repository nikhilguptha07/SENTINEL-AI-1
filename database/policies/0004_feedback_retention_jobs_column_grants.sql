-- SENTINEL AI — RLS Column Grant Hardening Proposal (0004)
-- Purpose: Prevent authenticated org members from reading internal worker fencing
-- columns (`claim_token`, `claimed_by_worker`, `lease_expires_at`) directly via
-- Supabase PostgREST while keeping `service_role` full access intact.
--
-- Non-destructive & idempotent. Review carefully and obtain explicit approval
-- before applying to any Supabase project.

revoke select on table public.feedback_retention_jobs from authenticated;

grant select (
    id,
    organization_id,
    incident_id,
    feedback_id,
    idempotency_key,
    hindsight_document_id,
    status,
    attempt_count,
    last_error,
    memory_reference_id,
    created_at,
    updated_at
) on table public.feedback_retention_jobs to authenticated;
