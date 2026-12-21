-- SENTINEL AI — Migration 0006: Organization Invitations & Safe Team Management RPCs
-- Non-destructive, idempotent migration layered cleanly over 0001–0005.
-- Historical migrations (0001–0005) are NOT modified.
--
-- Security guarantees:
--   1. Only SHA-256 hex token hashes (`token_hash`) are stored — plaintext invite tokens are never persisted.
--   2. Inviteable roles are strictly restricted to `'admin'` and `'member'` (never `'owner'`).
--   3. Duplicate active (`status = 'pending'`) invitations per (organization_id, lower(email)) are blocked.
--   4. Acceptance is atomic, single-use (idempotent only for the accepting user), email-matched,
--      expiry-checked against PostgreSQL `now()`, and NEVER creates a new organization.
--   5. `handle_new_user()` skips personal workspace creation when signing up with a valid matching
--      pending invitation token and email (auto-joins only if email is already confirmed).
--   6. Last/existing owner cannot be removed or demoted through team management RPCs.

-- ============================================================================
-- 1. Organization Invitations Table
-- ============================================================================
create table if not exists public.organization_invitations (
    id uuid primary key default gen_random_uuid(),
    organization_id uuid not null references public.organizations (id) on delete cascade,
    email text not null check (
        char_length(btrim(email)) between 3 and 254
        and email = lower(btrim(email))
        and position('@' in email) > 1
    ),
    role text not null default 'member' check (role in ('admin', 'member')),
    token_hash text not null unique check (token_hash ~ '^[0-9a-f]{64}$'),
    status text not null default 'pending' check (status in ('pending', 'accepted', 'revoked', 'expired')),
    invited_by uuid references public.profiles (id) on delete set null,
    accepted_by uuid references public.profiles (id) on delete set null,
    accepted_at timestamptz,
    revoked_by uuid references public.profiles (id) on delete set null,
    revoked_at timestamptz,
    expires_at timestamptz not null,
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now(),
    constraint chk_org_invitations_expiry_after_create check (expires_at > created_at)
);

-- At most one active pending invitation per normalized email within an organization.
create unique index if not exists uq_org_invitations_active_email
    on public.organization_invitations (organization_id, email)
    where (status = 'pending');

create index if not exists idx_org_invitations_org_status_expires
    on public.organization_invitations (organization_id, status, expires_at desc);

create index if not exists idx_org_invitations_email_status
    on public.organization_invitations (email, status);

drop trigger if exists trg_organization_invitations_set_updated_at on public.organization_invitations;
create trigger trg_organization_invitations_set_updated_at
    before update on public.organization_invitations
    for each row
    execute function public.set_updated_at();

-- ============================================================================
-- 2. Service-Role Atomic RPCs (all enforce server-side role & tenant guards)
-- ============================================================================

create or replace function public.create_organization_invitation_atomic(
    p_actor_user_id uuid,
    p_organization_id uuid,
    p_email text,
    p_role text,
    p_token_hash text,
    p_ttl_seconds integer default 259200
)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
    v_now timestamptz := now();
    v_email text := lower(btrim(coalesce(p_email, '')));
    v_role text := lower(btrim(coalesce(p_role, 'member')));
    v_ttl integer := greatest(3600, least(coalesce(p_ttl_seconds, 259200), 1209600));
    v_actor_role text;
    v_already_member boolean := false;
    v_existing_id uuid;
    v_inserted public.organization_invitations;
begin
    if p_actor_user_id is null or p_organization_id is null then
        raise exception 'FORBIDDEN: verified actor and organization are required'
            using errcode = '42501';
    end if;

    if v_email = '' or char_length(v_email) < 3 or char_length(v_email) > 254 or position('@' in v_email) <= 1 then
        raise exception 'INVALID_EMAIL: invitation email address is invalid'
            using errcode = '22023';
    end if;

    if v_role not in ('admin', 'member') then
        raise exception 'INVALID_ROLE: only admin or member roles can be invited'
            using errcode = '22023';
    end if;

    if p_token_hash is null or p_token_hash !~ '^[0-9a-f]{64}$' then
        raise exception 'INVALID_TOKEN_HASH: token_hash must be a 64-character lowercase SHA-256 hex digest'
            using errcode = '22023';
    end if;

    -- Lock organization row to serialize invitation creation against role/org mutations.
    perform 1
      from public.organizations o
     where o.id = p_organization_id
       for update;

    if not found then
        raise exception 'ORG_NOT_FOUND: organization % does not exist', p_organization_id
            using errcode = 'P0002';
    end if;

    select om.role
      into v_actor_role
      from public.organization_members om
     where om.organization_id = p_organization_id
       and om.user_id = p_actor_user_id
       for update;

    if v_actor_role is null or v_actor_role not in ('owner', 'admin') then
        raise exception 'FORBIDDEN: only organization owners and admins may invite members'
            using errcode = '42501';
    end if;

    if v_actor_role = 'admin' and v_role <> 'member' then
        raise exception 'FORBIDDEN: organization admins may invite member roles only'
            using errcode = '42501';
    end if;

    -- Prevent inviting an email that already belongs to this organization.
    select exists (
        select 1
          from public.organization_members om
          join public.profiles p on p.id = om.user_id
         where om.organization_id = p_organization_id
           and lower(btrim(coalesce(p.email, ''))) = v_email
    ) into v_already_member;

    if v_already_member then
        raise exception 'ALREADY_MEMBER: user with this email is already a member of the organization'
            using errcode = '23505';
    end if;

    -- Lazily expire any stale pending invitation for this (org, email).
    update public.organization_invitations
       set status = 'expired'
     where organization_id = p_organization_id
       and email = v_email
       and status = 'pending'
       and expires_at <= v_now;

    select i.id
      into v_existing_id
      from public.organization_invitations i
     where i.organization_id = p_organization_id
       and i.email = v_email
       and i.status = 'pending'
       for update;

    if v_existing_id is not null then
        raise exception 'DUPLICATE_INVITATION: an active pending invitation already exists for this email'
            using errcode = '23505';
    end if;

    insert into public.organization_invitations (
        organization_id,
        email,
        role,
        token_hash,
        status,
        invited_by,
        expires_at,
        created_at,
        updated_at
    ) values (
        p_organization_id,
        v_email,
        v_role,
        p_token_hash,
        'pending',
        p_actor_user_id,
        v_now + make_interval(secs => v_ttl),
        v_now,
        v_now
    )
    returning * into v_inserted;

    return jsonb_build_object(
        'id', v_inserted.id,
        'organization_id', v_inserted.organization_id,
        'email', v_inserted.email,
        'role', v_inserted.role,
        'status', v_inserted.status,
        'invited_by', v_inserted.invited_by,
        'accepted_by', v_inserted.accepted_by,
        'accepted_at', v_inserted.accepted_at,
        'revoked_by', v_inserted.revoked_by,
        'revoked_at', v_inserted.revoked_at,
        'expires_at', v_inserted.expires_at,
        'created_at', v_inserted.created_at
    );
end;
$$;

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

    select *
      into v_invite
      from public.organization_invitations i
     where i.token_hash = p_token_hash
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

    select o.name
      into v_org_name
      from public.organizations o
     where o.id = v_invite.organization_id
       for update;

    if v_org_name is null then
        raise exception 'ORG_NOT_FOUND: invited organization no longer exists'
            using errcode = 'P0002';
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

create or replace function public.update_org_member_role_atomic(
    p_actor_user_id uuid,
    p_organization_id uuid,
    p_target_user_id uuid,
    p_new_role text
)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
    v_role text := lower(btrim(coalesce(p_new_role, '')));
    v_actor_role text;
    v_target_role text;
    v_updated public.organization_members;
begin
    if p_actor_user_id is null or p_organization_id is null then
        raise exception 'FORBIDDEN: verified actor and organization are required'
            using errcode = '42501';
    end if;

    if p_target_user_id is null then
        raise exception 'INVALID_TARGET: target_user_id is required'
            using errcode = '22023';
    end if;

    if v_role not in ('admin', 'member') then
        raise exception 'INVALID_ROLE: role must be admin or member; use transfer_org_ownership for owner transfers'
            using errcode = '22023';
    end if;

    perform 1
      from public.organizations o
     where o.id = p_organization_id
       for update;

    if not found then
        raise exception 'ORG_NOT_FOUND: organization % does not exist', p_organization_id
            using errcode = 'P0002';
    end if;

    select om.role
      into v_actor_role
      from public.organization_members om
     where om.organization_id = p_organization_id
       and om.user_id = p_actor_user_id
       for update;

    if v_actor_role is distinct from 'owner' then
        raise exception 'FORBIDDEN: only the organization owner may update member roles'
            using errcode = '42501';
    end if;

    select om.role
      into v_target_role
      from public.organization_members om
     where om.organization_id = p_organization_id
       and om.user_id = p_target_user_id
       for update;

    if v_target_role is null then
        raise exception 'MEMBER_NOT_FOUND: target user is not a member of this organization'
            using errcode = 'P0002';
    end if;

    if v_target_role = 'owner' then
        raise exception 'LAST_OWNER_PROTECTED: the organization owner cannot be demoted'
            using errcode = '23505';
    end if;

    update public.organization_members
       set role = v_role
     where organization_id = p_organization_id
       and user_id = p_target_user_id
       and role <> 'owner'
    returning * into v_updated;

    return jsonb_build_object(
        'organization_id', v_updated.organization_id,
        'user_id', v_updated.user_id,
        'role', v_updated.role,
        'created_at', v_updated.created_at
    );
end;
$$;

create or replace function public.remove_org_member_atomic(
    p_actor_user_id uuid,
    p_organization_id uuid,
    p_target_user_id uuid
)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
    v_actor_role text;
    v_target_role text;
    v_owner_count integer := 0;
begin
    if p_actor_user_id is null or p_organization_id is null then
        raise exception 'FORBIDDEN: verified actor and organization are required'
            using errcode = '42501';
    end if;

    if p_target_user_id is null then
        raise exception 'INVALID_TARGET: target_user_id is required'
            using errcode = '22023';
    end if;

    perform 1
      from public.organizations o
     where o.id = p_organization_id
       for update;

    if not found then
        raise exception 'ORG_NOT_FOUND: organization % does not exist', p_organization_id
            using errcode = 'P0002';
    end if;

    select om.role
      into v_actor_role
      from public.organization_members om
     where om.organization_id = p_organization_id
       and om.user_id = p_actor_user_id
       for update;

    if v_actor_role is null or v_actor_role not in ('owner', 'admin') then
        raise exception 'FORBIDDEN: only organization owners and admins may remove members'
            using errcode = '42501';
    end if;

    select om.role
      into v_target_role
      from public.organization_members om
     where om.organization_id = p_organization_id
       and om.user_id = p_target_user_id
       for update;

    if v_target_role is null then
        raise exception 'MEMBER_NOT_FOUND: target user is not a member of this organization'
            using errcode = 'P0002';
    end if;

    if v_actor_role = 'admin' and v_target_role <> 'member' then
        raise exception 'FORBIDDEN: organization admins may remove member roles only'
            using errcode = '42501';
    end if;

    if v_target_role = 'owner' then
        select count(*)
          into v_owner_count
          from public.organization_members om
         where om.organization_id = p_organization_id
           and om.role = 'owner';

        raise exception 'LAST_OWNER_PROTECTED: the organization owner cannot be removed (owners=%)', v_owner_count
            using errcode = '23505';
    end if;

    delete from public.organization_members
     where organization_id = p_organization_id
       and user_id = p_target_user_id
       and role <> 'owner';

    return jsonb_build_object(
        'organization_id', p_organization_id,
        'user_id', p_target_user_id,
        'removed_role', v_target_role,
        'removed', true
    );
end;
$$;

create or replace function public.revoke_organization_invitation_atomic(
    p_actor_user_id uuid,
    p_organization_id uuid,
    p_invitation_id uuid
)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
    v_now timestamptz := now();
    v_actor_role text;
    v_invite public.organization_invitations;
    v_updated public.organization_invitations;
begin
    if p_actor_user_id is null or p_organization_id is null then
        raise exception 'FORBIDDEN: verified actor and organization are required'
            using errcode = '42501';
    end if;

    if p_invitation_id is null then
        raise exception 'INVITATION_NOT_FOUND: invitation_id is required'
            using errcode = 'P0002';
    end if;

    perform 1
      from public.organizations o
     where o.id = p_organization_id
       for update;

    if not found then
        raise exception 'ORG_NOT_FOUND: organization % does not exist', p_organization_id
            using errcode = 'P0002';
    end if;

    select om.role
      into v_actor_role
      from public.organization_members om
     where om.organization_id = p_organization_id
       and om.user_id = p_actor_user_id
       for update;

    if v_actor_role is null or v_actor_role not in ('owner', 'admin') then
        raise exception 'FORBIDDEN: only organization owners and admins may revoke invitations'
            using errcode = '42501';
    end if;

    select *
      into v_invite
      from public.organization_invitations i
     where i.id = p_invitation_id
       and i.organization_id = p_organization_id
       for update;

    if not found then
        raise exception 'INVITATION_NOT_FOUND: invitation was not found in this organization'
            using errcode = 'P0002';
    end if;

    if v_actor_role = 'admin' and v_invite.role <> 'member' then
        raise exception 'FORBIDDEN: organization admins may revoke member invitations only'
            using errcode = '42501';
    end if;

    if v_invite.status <> 'pending' then
        raise exception 'INVITATION_NOT_PENDING: invitation is already %', v_invite.status
            using errcode = '23505';
    end if;

    if v_invite.expires_at <= v_now then
        raise exception 'INVITATION_EXPIRED: invitation has already expired'
            using errcode = '22023';
    end if;

    update public.organization_invitations
       set status = 'revoked',
           revoked_by = p_actor_user_id,
           revoked_at = v_now
     where id = v_invite.id
       and organization_id = p_organization_id
       and status = 'pending'
    returning * into v_updated;

    return jsonb_build_object(
        'id', v_updated.id,
        'organization_id', v_updated.organization_id,
        'email', v_updated.email,
        'role', v_updated.role,
        'status', v_updated.status,
        'invited_by', v_updated.invited_by,
        'accepted_by', v_updated.accepted_by,
        'accepted_at', v_updated.accepted_at,
        'revoked_by', v_updated.revoked_by,
        'revoked_at', v_updated.revoked_at,
        'expires_at', v_updated.expires_at,
        'created_at', v_updated.created_at
    );
end;
$$;

create or replace function public.provision_personal_workspace_atomic(
    p_user_id uuid,
    p_user_email text,
    p_workspace_name text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
    v_email text := lower(btrim(coalesce(p_user_email, '')));
    v_has_org boolean := false;
    v_new_org_id uuid;
    v_name text;
    v_slug text;
    v_bank_id text;
begin
    if p_user_id is null or v_email = '' then
        raise exception 'EMAIL_REQUIRED: verified authenticated user email is required'
            using errcode = '42501';
    end if;

    insert into public.profiles (id, email, full_name)
    values (p_user_id, v_email, split_part(v_email, '@', 1))
    on conflict (id) do nothing;

    -- Serialize concurrent recovery attempts for the same user.
    perform 1
      from public.profiles p
     where p.id = p_user_id
       for update;

    select exists (
        select 1
          from public.organization_members om
         where om.user_id = p_user_id
    ) into v_has_org;

    if v_has_org then
        raise exception 'ALREADY_HAS_ORGANIZATION: user already belongs to an organization'
            using errcode = '23505';
    end if;

    v_new_org_id := gen_random_uuid();
    v_name := left(
        coalesce(
            nullif(btrim(coalesce(p_workspace_name, '')), ''),
            split_part(v_email, '@', 1) || ' Workspace'
        ),
        120
    );
    if char_length(v_name) < 2 then
        v_name := 'SENTINEL Workspace';
    end if;
    v_slug := 'org-' || replace(left(v_new_org_id::text, 18), '-', '');
    v_bank_id := public.build_hindsight_bank_id(v_new_org_id);

    insert into public.organizations (id, name, slug, hindsight_bank_id, created_by, is_demo)
    values (v_new_org_id, v_name, v_slug, v_bank_id, p_user_id, false);

    insert into public.organization_members (organization_id, user_id, role)
    values (v_new_org_id, p_user_id, 'owner')
    on conflict (organization_id, user_id) do nothing;

    return jsonb_build_object(
        'organization_id', v_new_org_id,
        'name', v_name,
        'role', 'owner',
        'is_demo', false,
        'hindsight_bank_id', v_bank_id
    );
end;
$$;

revoke all on function public.create_organization_invitation_atomic(uuid, uuid, text, text, text, integer) from public, anon, authenticated;
grant execute on function public.create_organization_invitation_atomic(uuid, uuid, text, text, text, integer) to service_role;

revoke all on function public.accept_organization_invitation_atomic(text, uuid, text) from public, anon, authenticated;
grant execute on function public.accept_organization_invitation_atomic(text, uuid, text) to service_role;

revoke all on function public.revoke_organization_invitation_atomic(uuid, uuid, uuid) from public, anon, authenticated;
grant execute on function public.revoke_organization_invitation_atomic(uuid, uuid, uuid) to service_role;

revoke all on function public.provision_personal_workspace_atomic(uuid, text, text) from public, anon, authenticated;
grant execute on function public.provision_personal_workspace_atomic(uuid, text, text) to service_role;

revoke all on function public.update_org_member_role_atomic(uuid, uuid, uuid, text) from public, anon, authenticated;
grant execute on function public.update_org_member_role_atomic(uuid, uuid, uuid, text) to service_role;

revoke all on function public.remove_org_member_atomic(uuid, uuid, uuid) from public, anon, authenticated;
grant execute on function public.remove_org_member_atomic(uuid, uuid, uuid) to service_role;

-- ============================================================================
-- 3. Invite-Aware handle_new_user() (prevents spawning a duplicate org on invited signup)
-- ============================================================================
-- Live Supabase verification note (L-01):
--   0001_initial_schema.sql enables `pgcrypto`; Supabase Cloud typically installs it
--   in the `extensions` schema. Confirm before production rollout with:
--     select n.nspname from pg_proc p
--       join pg_namespace n on n.oid = p.pronamespace
--      where p.proname = 'digest';
create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = public, auth, extensions, pg_temp
as $$
declare
    requested_org_text text;
    requested_org_id uuid;
    demo_org_exists boolean := false;
    invite_token_raw text;
    invite_token_hash text;
    v_invite public.organization_invitations;
    v_email text;
    new_org_id uuid;
    derived_name text;
    derived_slug text;
begin
    v_email := lower(btrim(coalesce(new.email, '')));

    insert into public.profiles (id, email, full_name, avatar_url)
    values (
        new.id,
        new.email,
        coalesce(nullif(trim(new.raw_user_meta_data->>'full_name'), ''), split_part(coalesce(new.email, 'sre'), '@', 1)),
        nullif(trim(new.raw_user_meta_data->>'avatar_url'), '')
    )
    on conflict (id) do update
        set email = coalesce(excluded.email, public.profiles.email),
            full_name = coalesce(nullif(excluded.full_name, ''), public.profiles.full_name),
            updated_at = now();

    -- Always read and immediately strip plaintext `invite_token` from auth.users.raw_user_meta_data
    -- so raw invite tokens never persist in auth records or JWT `user_metadata` claims.
    invite_token_raw := nullif(trim(coalesce(new.raw_user_meta_data->>'invite_token', '')), '');
    if new.raw_user_meta_data ? 'invite_token' then
        update auth.users
           set raw_user_meta_data = coalesce(raw_user_meta_data, '{}'::jsonb) - 'invite_token'
         where id = new.id;
    end if;

    -- If signing up with a valid, unexpired, email-matching invitation token,
    -- NEVER create a separate personal workspace for the invited user.
    if invite_token_raw is not null and v_email <> '' then
        invite_token_hash := encode(digest(convert_to(invite_token_raw, 'UTF8'), 'sha256'), 'hex');
        select *
          into v_invite
          from public.organization_invitations i
         where i.token_hash = invite_token_hash
           and i.email = v_email
           and i.status = 'pending'
           and i.expires_at > now()
           for update;

        if found then
            -- Auto-join ONLY if Supabase Auth has already confirmed the user's email;
            -- otherwise wait for verified email login + POST /api/v1/invitations/accept.
            if new.email_confirmed_at is not null then
                insert into public.organization_members (organization_id, user_id, role)
                values (v_invite.organization_id, new.id, v_invite.role)
                on conflict (organization_id, user_id) do nothing;

                update public.organization_invitations
                   set status = 'accepted',
                       accepted_by = new.id,
                       accepted_at = now()
                 where id = v_invite.id
                   and status = 'pending';
            end if;
            return new;
        end if;
    end if;

    -- Preserve 0002 demo-only auto-join behavior (never allows joining private orgs via metadata).
    requested_org_text := nullif(trim(new.raw_user_meta_data->>'organization_id'), '');
    if requested_org_text is not null
       and requested_org_text ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' then
        requested_org_id := requested_org_text::uuid;

        select exists (
            select 1
            from public.organizations o
            where o.id = requested_org_id
              and o.is_demo = true
        ) into demo_org_exists;

        if demo_org_exists then
            insert into public.organization_members (organization_id, user_id, role)
            values (requested_org_id, new.id, 'member')
            on conflict (organization_id, user_id) do nothing;
            return new;
        end if;
    end if;

    -- Standard non-invited signup: create a dedicated isolated organization with role='owner'.
    new_org_id := gen_random_uuid();
    derived_name := coalesce(
        nullif(trim(new.raw_user_meta_data->>'organization_name'), ''),
        coalesce(nullif(trim(new.raw_user_meta_data->>'full_name'), ''), 'SENTINEL') || ' Workspace'
    );
    derived_name := left(derived_name, 120);
    if char_length(derived_name) < 2 then
        derived_name := 'SENTINEL Workspace';
    end if;
    derived_slug := 'org-' || replace(left(new_org_id::text, 18), '-', '');

    insert into public.organizations (id, name, slug, hindsight_bank_id, created_by, is_demo)
    values (
        new_org_id,
        derived_name,
        derived_slug,
        public.build_hindsight_bank_id(new_org_id),
        new.id,
        false
    );

    insert into public.organization_members (organization_id, user_id, role)
    values (new_org_id, new.id, 'owner')
    on conflict (organization_id, user_id) do nothing;

    return new;
end;
$$;
