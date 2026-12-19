-- SENTINEL AI — Atomic Lease-Fenced Feedback Retention RPC Proposal (0004)
-- Purpose: Guarantee single-transaction atomicity when a worker completes a
-- Hindsight feedback retention job. Eliminates the split-write race where a
-- stale worker whose lease expired could insert into `memory_references` or
-- mark `incident_feedback.retained_in_memory = true` after another worker
-- reclaimed the job.
--
-- Non-destructive & idempotent (`create or replace function`).
-- Review carefully and obtain explicit approval before applying to any
-- Supabase project. NEVER run directly against production without staging check.

create or replace function public.complete_feedback_retention_job_atomic(
    p_job_id uuid,
    p_organization_id uuid,
    p_incident_id uuid,
    p_feedback_id uuid,
    p_claim_token text,
    p_bank_id text,
    p_hindsight_document_id text,
    p_verified boolean,
    p_summary text,
    p_metadata jsonb default '{}'::jsonb,
    p_existing_memory_reference_id text default null,
    p_now timestamptz default null
)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
    v_job public.feedback_retention_jobs;
    v_updated_job public.feedback_retention_jobs;
    v_mem_row public.memory_references;
    v_memory_ref_id text;
    v_fb_rows integer := 0;
    v_job_rows integer := 0;
    -- Authoritative lease-expiry validation always uses PostgreSQL server clock now().
    -- p_now is retained strictly for RPC signature backward compatibility and ignored.
    v_effective_now timestamptz := now();
begin
    if p_claim_token is null or char_length(btrim(p_claim_token)) = 0 then
        raise exception 'STALE_WORKER_CLAIM: claim_token is required'
            using errcode = '40001';
    end if;

    -- Lock the job row for the duration of this transaction so concurrent
    -- reclaimers or stale workers serialize strictly on this row.
    select *
      into v_job
      from public.feedback_retention_jobs
     where id = p_job_id
       and organization_id = p_organization_id
       and feedback_id = p_feedback_id
       for update;

    if not found then
        raise exception 'RETENTION_JOB_NOT_FOUND: retention job % not found', p_job_id
            using errcode = 'P0002';
    end if;

    if v_job.incident_id <> p_incident_id
       or v_job.status <> 'claimed'
       or v_job.claim_token is distinct from p_claim_token
       or v_job.lease_expires_at is null
       or v_job.lease_expires_at <= v_effective_now then
        raise exception 'STALE_WORKER_CLAIM: retention job lease expired or reclaimed by another worker'
            using errcode = '40001';
    end if;

    -- Reuse an existing retain reference for this feedback if present so retries
    -- after a crash/timeout between Hindsight retain and DB completion stay idempotent.
    select *
      into v_mem_row
      from public.memory_references
     where organization_id = p_organization_id
       and incident_id = p_incident_id
       and feedback_id = p_feedback_id
       and operation = 'retain'
     order by created_at desc
     limit 1;

    if not found then
        if p_existing_memory_reference_id is not null then
            raise exception 'MISSING_MEMORY_REFERENCE: existing memory reference % was not found for feedback %',
                p_existing_memory_reference_id, p_feedback_id
                using errcode = 'P0002';
        end if;
        insert into public.memory_references (
            organization_id,
            incident_id,
            feedback_id,
            bank_id,
            operation,
            hindsight_document_id,
            verified,
            summary,
            metadata,
            created_at
        ) values (
            p_organization_id,
            p_incident_id,
            p_feedback_id,
            p_bank_id,
            'retain',
            p_hindsight_document_id,
            coalesce(p_verified, false),
            p_summary,
            coalesce(p_metadata, '{}'::jsonb),
            v_effective_now
        )
        returning * into v_mem_row;
    elsif p_existing_memory_reference_id is not null
          and p_existing_memory_reference_id is distinct from v_mem_row.hindsight_document_id
          and p_existing_memory_reference_id is distinct from v_mem_row.id::text then
        raise exception 'MISSING_MEMORY_REFERENCE: existing memory reference % does not match stored reference for feedback %',
            p_existing_memory_reference_id, p_feedback_id
            using errcode = 'P0002';
    end if;

    v_memory_ref_id := coalesce(
        p_existing_memory_reference_id,
        v_mem_row.hindsight_document_id,
        p_hindsight_document_id,
        v_mem_row.id::text
    );

    -- Update feedback retention flag and require exactly 1 row updated;
    -- zero updated rows rolls back the entire transaction including memory_references.
    update public.incident_feedback
       set retained_in_memory = true
     where id = p_feedback_id
       and organization_id = p_organization_id;

    get diagnostics v_fb_rows = row_count;
    if v_fb_rows <> 1 then
        raise exception 'FEEDBACK_UPDATE_ZERO_ROWS: expected 1 feedback row updated, got %', v_fb_rows
            using errcode = 'P0002';
    end if;

    update public.feedback_retention_jobs
       set status = 'completed',
           claim_token = null,
           lease_expires_at = null,
           hindsight_document_id = p_hindsight_document_id,
           memory_reference_id = v_memory_ref_id,
           last_error = null,
           updated_at = v_effective_now
     where id = p_job_id
       and organization_id = p_organization_id
       and feedback_id = p_feedback_id
       and status = 'claimed'
       and claim_token = p_claim_token
       and lease_expires_at > v_effective_now
    returning * into v_updated_job;

    get diagnostics v_job_rows = row_count;
    if v_job_rows <> 1 then
        raise exception 'STALE_WORKER_CLAIM: retention job claim lost during finalization'
            using errcode = '40001';
    end if;

    return jsonb_build_object(
        'job', to_jsonb(v_updated_job),
        'memory_reference', case when v_mem_row.id is not null then to_jsonb(v_mem_row) else null end,
        'memory_reference_id', v_memory_ref_id,
        'feedback_retained', true
    );
end;
$$;

-- Internal worker RPC: callable strictly by trusted backend service_role only.
revoke all on function public.complete_feedback_retention_job_atomic(
    uuid, uuid, uuid, uuid, text, text, text, boolean, text, jsonb, text, timestamptz
) from public, anon, authenticated;

grant execute on function public.complete_feedback_retention_job_atomic(
    uuid, uuid, uuid, uuid, text, text, text, boolean, text, jsonb, text, timestamptz
) to service_role;
