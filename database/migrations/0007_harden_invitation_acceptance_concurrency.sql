-- SENTINEL AI — Migration 0007: Harden Invitation Acceptance Concurrency (Forward-Only)
-- Layered cleanly over already-applied migrations 0001–0006.
-- Does NOT modify, rewrite, or rerun migration 0006_organization_invitations.sql.
--
-- Fixes applied via CREATE OR REPLACE FUNCTION public.accept_organization_invitation_atomic:
--   M-01: Standardizes lock ordering to `organizations` -> `organization_invitations`
--         (via an unlocked `organization_id` lookup first) to match create/revoke RPCs
--         and eliminate potential AB-BA deadlocks (40P01) with revoke_organization_invitation_atomic.
--   M-02: Acquires a `FOR UPDATE` row lock on `public.profiles` immediately after the
--         idempotent profile upsert because `ON CONFLICT DO NOTHING` does not lock an
--         existing row; serializes against concurrent `provision_personal_workspace_atomic`.
--
-- Preserves exact signature, return type (`jsonb`), `SECURITY DEFINER`, `search_path = public, pg_temp`,
-- email-match-before-status check, idempotent same-user replay, expiry/revocation/reuse guards,
-- existing-role preservation, and `service_role`-only EXECUTE grants.

create or replace function public.accept_organization_invitation_atomic(
    p_token_hash text,
    p_user_id uuid,
    p_user_email text
)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
    v_now timestamptz := now();
    v_email text := lower(btrim(coalesce(p_user_email, '')));
    v_org_id uuid;
    v_invite public.organization_invitations;
    v_org_name text;
    v_existing_role text;
begin
    if p_user_id is null or v_email = '' then
        raise exception 'EMAIL_REQUIRED: verified authenticated user email is required to accept an invitation'
            using errcode = '42501';
    end if;

    if p_token_hash is null or p_token_hash !~ '^[0-9a-f]{64}$' then
        raise exception 'INVITATION_NOT_FOUND: invitation token is invalid'
            using errcode = 'P0002';
    end if;

    -- M-01: Read organization_id without locking first, then lock organizations BEFORE
    -- organization_invitations to match create/revoke lock order and prevent AB-BA deadlocks.
    select i.organization_id
      into v_org_id
      from public.organization_invitations i
     where i.token_hash = p_token_hash;

    if not found then
        raise exception 'INVITATION_NOT_FOUND: invitation was not found'
            using errcode = 'P0002';
    end if;

    select o.name
      into v_org_name
      from public.organizations o
     where o.id = v_org_id
       for update;

    if not found then
        raise exception 'ORG_NOT_FOUND: invited organization no longer exists'
            using errcode = 'P0002';
    end if;

    select *
      into v_invite
      from public.organization_invitations i
     where i.token_hash = p_token_hash
       and i.organization_id = v_org_id
       for update;

    if not found then
        raise exception 'INVITATION_NOT_FOUND: invitation was not found'
            using errcode = 'P0002';
    end if;

    -- Always verify invited email matches caller email before exposing status or mutating rows.
    if v_invite.email <> v_email then
        raise exception 'INVITATION_EMAIL_MISMATCH: invitation does not match the signed-in email address'
            using errcode = '42501';
    end if;

    -- Idempotent replay ONLY for the same user who originally accepted this invitation.
    if v_invite.status = 'accepted' then
        if v_invite.accepted_by = p_user_id then
            select om.role
              into v_existing_role
              from public.organization_members om
             where om.organization_id = v_invite.organization_id
               and om.user_id = p_user_id;

            return jsonb_build_object(
                'replayed', true,
                'already_member', true,
                'invitation_id', v_invite.id,
                'organization_id', v_invite.organization_id,
                'organization_name', v_org_name,
                'role', coalesce(v_existing_role, v_invite.role),
                'status', 'accepted'
            );
        end if;
        raise exception 'INVITATION_ALREADY_USED: invitation token has already been used'
            using errcode = '23505';
    end if;

    if v_invite.status = 'revoked' then
        raise exception 'INVITATION_REVOKED: invitation has been revoked'
            using errcode = '42501';
    end if;

    if v_invite.status = 'expired' or v_invite.expires_at <= v_now then
        raise exception 'INVITATION_EXPIRED: invitation has expired'
            using errcode = '22023';
    end if;

    -- Ensure profile row exists (supports pre-migration-0002 auth users safely).
    insert into public.profiles (id, email)
    values (p_user_id, v_email)
    on conflict (id) do nothing;

    -- M-02: Lock profiles row FOR UPDATE because ON CONFLICT DO NOTHING does not lock
    -- an existing row; serializes against concurrent provision_personal_workspace_atomic.
    perform 1
      from public.profiles p
     where p.id = p_user_id
       for update;

    -- Add membership to the EXISTING organization without downgrading any existing higher role.
    -- Never creates a new organization.
    select om.role
      into v_existing_role
      from public.organization_members om
     where om.organization_id = v_invite.organization_id
       and om.user_id = p_user_id
       for update;

    if v_existing_role is null then
        insert into public.organization_members (organization_id, user_id, role)
        values (v_invite.organization_id, p_user_id, v_invite.role)
        on conflict (organization_id, user_id) do nothing;

        select om.role
          into v_existing_role
          from public.organization_members om
         where om.organization_id = v_invite.organization_id
           and om.user_id = p_user_id;
    end if;

    update public.organization_invitations
       set status = 'accepted',
           accepted_by = p_user_id,
           accepted_at = v_now
     where id = v_invite.id
       and status = 'pending';

    return jsonb_build_object(
        'replayed', false,
        'already_member', false,
        'invitation_id', v_invite.id,
        'organization_id', v_invite.organization_id,
        'organization_name', v_org_name,
        'role', coalesce(v_existing_role, v_invite.role),
        'status', 'accepted'
    );
end;
$$;

revoke all on function public.accept_organization_invitation_atomic(text, uuid, text) from public, anon, authenticated;
grant execute on function public.accept_organization_invitation_atomic(text, uuid, text) to service_role;
