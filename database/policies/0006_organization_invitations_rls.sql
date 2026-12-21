-- SENTINEL AI — RLS Policy Hardening for Organization Invitations (0006)
-- Purpose:
--   1. Enable RLS on `public.organization_invitations`.
--   2. Block ALL `anon` access.
--   3. Prevent ordinary `member` users from querying invitations.
--   4. Allow `owner` / `admin` SELECT via PostgREST ONLY on non-secret columns
--      (explicitly EXCLUDES `token_hash`).
--   5. Block all direct authenticated INSERT/UPDATE/DELETE — mutations go strictly
--      through FastAPI + `service_role` atomic RPCs.
--
-- Non-destructive & idempotent. Review carefully and obtain explicit approval
-- before applying to any Supabase project.

alter table public.organization_invitations enable row level security;

revoke all on table public.organization_invitations from public, anon, authenticated;

-- Explicitly exclude `token_hash` from authenticated SELECT column grants.
grant select (
    id,
    organization_id,
    email,
    role,
    status,
    invited_by,
    accepted_by,
    accepted_at,
    revoked_by,
    revoked_at,
    expires_at,
    created_at,
    updated_at
) on table public.organization_invitations to authenticated;

grant select, insert, update, delete
    on table public.organization_invitations
    to service_role;

drop policy if exists "org_invitations_select_admin" on public.organization_invitations;
create policy "org_invitations_select_admin"
    on public.organization_invitations
    for select
    to authenticated
    using (public.is_org_admin(organization_id));
