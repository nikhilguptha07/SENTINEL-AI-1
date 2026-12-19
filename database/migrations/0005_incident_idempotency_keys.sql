-- SENTINEL AI — Persistent Incident Idempotency Keys Proposal (0005)
-- Purpose: Provide organization-scoped, concurrency-safe server-side
-- `Idempotency-Key` deduplication for `POST /api/v1/incidents` with 24-hour TTL
-- retention and payload-mismatch conflict detection.
--
-- Retention / Expiry Policy:
--   Rows expire 24 hours after creation (`expires_at = now() + interval '24 hours'`).
--   Expired rows are replaced lazily on reuse of the same `(organization_id, idempotency_key)`
--   and may be pruned safely by a scheduled maintenance job deleting rows where `expires_at < now()`.
--
-- Non-destructive & idempotent. Review carefully and obtain explicit approval
-- before applying to any Supabase project.

create table if not exists public.incident_idempotency_keys (
    id uuid primary key default gen_random_uuid(),
    organization_id uuid not null references public.organizations(id) on delete cascade,
    idempotency_key text not null check (char_length(btrim(idempotency_key)) between 1 and 128),
    request_fingerprint text not null check (request_fingerprint ~ '^[0-9a-f]{64}$'),
    incident_id uuid not null references public.incidents(id) on delete cascade,
    created_by uuid references public.profiles(id) on delete set null,
    expires_at timestamptz not null default (now() + interval '24 hours'),
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now(),
    constraint uq_incident_idempotency_org_key unique (organization_id, idempotency_key)
);

create index if not exists idx_incident_idempotency_expires_at
    on public.incident_idempotency_keys(expires_at);

drop trigger if exists trg_incident_idempotency_keys_set_updated_at on public.incident_idempotency_keys;
create trigger trg_incident_idempotency_keys_set_updated_at
before update on public.incident_idempotency_keys
for each row execute function public.set_updated_at();

alter table public.incident_idempotency_keys enable row level security;

revoke all on table public.incident_idempotency_keys from public, anon, authenticated;
grant select, insert, update, delete on table public.incident_idempotency_keys to service_role;

create or replace function public.create_incident_idempotent(
    p_user_id uuid,
    p_organization_id uuid,
    p_idempotency_key text,
    p_request_fingerprint text,
    p_title text,
    p_service_name text,
    p_environment text,
    p_description text,
    p_error_logs text,
    p_reported_severity text default null,
    p_metadata jsonb default '{}'::jsonb,
    p_ttl_seconds integer default 86400,
    p_now timestamptz default null
)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
    -- Authoritative TTL and expiry comparisons always use PostgreSQL server clock now().
    -- p_now is retained strictly for RPC signature backward compatibility and ignored.
    v_now timestamptz := now();
    v_expires_at timestamptz := v_now + make_interval(secs => greatest(coalesce(p_ttl_seconds, 86400), 60));
    v_existing public.incident_idempotency_keys;
    v_incident public.incidents;
    v_is_member boolean := false;
    v_lock_key bigint;
begin
    if p_user_id is null or p_organization_id is null then
        raise exception 'FORBIDDEN: verified user and organization are required'
            using errcode = '42501';
    end if;

    select exists (
        select 1
          from public.organization_members om
         where om.user_id = p_user_id
           and om.organization_id = p_organization_id
    ) into v_is_member;

    if not v_is_member then
        raise exception 'FORBIDDEN: user is not a member of organization %', p_organization_id
            using errcode = '42501';
    end if;

    if p_request_fingerprint is null or p_request_fingerprint !~ '^[0-9a-f]{64}$' then
        raise exception 'INVALID_FINGERPRINT: request_fingerprint must be a 64-character lowercase SHA-256 hex digest'
            using errcode = '22023';
    end if;

    -- Serialize concurrent requests sharing (organization_id, idempotency_key)
    -- within this transaction using a transaction-scoped advisory lock.
    v_lock_key := hashtextextended(p_organization_id::text || ':' || p_idempotency_key, 0);
    perform pg_advisory_xact_lock(v_lock_key);

    select *
      into v_existing
      from public.incident_idempotency_keys
     where organization_id = p_organization_id
       and idempotency_key = p_idempotency_key
       for update;

    if found then
        if v_existing.expires_at > v_now then
            if v_existing.request_fingerprint <> p_request_fingerprint then
                raise exception 'IDEMPOTENCY_CONFLICT: Idempotency-Key was already used with a different request payload'
                    using errcode = '23505';
            end if;

            select *
              into v_incident
              from public.incidents
             where id = v_existing.incident_id
               and organization_id = p_organization_id;

            if found then
                return jsonb_build_object(
                    'replayed', true,
                    'incident', to_jsonb(v_incident)
                );
            end if;
        end if;

        -- Expired (or orphaned) key: delete before inserting fresh record.
        delete from public.incident_idempotency_keys
         where id = v_existing.id;
    end if;

    insert into public.incidents (
        organization_id,
        created_by,
        title,
        service_name,
        environment,
        description,
        error_logs,
        reported_severity,
        status,
        metadata
    ) values (
        p_organization_id,
        p_user_id,
        p_title,
        p_service_name,
        p_environment,
        p_description,
        p_error_logs,
        p_reported_severity,
        'open',
        coalesce(p_metadata, '{}'::jsonb)
    )
    returning * into v_incident;

    insert into public.incident_idempotency_keys (
        organization_id,
        idempotency_key,
        request_fingerprint,
        incident_id,
        created_by,
        expires_at,
        created_at,
        updated_at
    ) values (
        p_organization_id,
        p_idempotency_key,
        p_request_fingerprint,
        v_incident.id,
        p_user_id,
        v_expires_at,
        v_now,
        v_now
    );

    return jsonb_build_object(
        'replayed', false,
        'incident', to_jsonb(v_incident)
    );
end;
$$;

revoke all on function public.create_incident_idempotent(
    uuid, uuid, text, text, text, text, text, text, text, text, jsonb, integer, timestamptz
) from public, anon, authenticated;

grant execute on function public.create_incident_idempotent(
    uuid, uuid, text, text, text, text, text, text, text, text, jsonb, integer, timestamptz
) to service_role;
