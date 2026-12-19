"""Offline integration & security regression checks for schema, RLS, datasets, and frontend safety."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

from memory import build_org_bank_id
from scripts.secret_scan import scan_repository
from scripts.seed_synthetic_data import load_catalog, validate_datasets

REPO_ROOT = Path(__file__).resolve().parents[2]
REQUIRED_TABLES = (
    "profiles",
    "organizations",
    "organization_members",
    "incidents",
    "incident_analyses",
    "incident_feedback",
    "memory_references",
)


def _read_policy_sql() -> tuple[str, str, str]:
    p1 = (REPO_ROOT / "database" / "policies" / "0001_rls_policies.sql").read_text(encoding="utf-8").lower()
    p2 = (REPO_ROOT / "database" / "policies" / "0002_rls_hardening.sql").read_text(encoding="utf-8").lower()
    return p1, p2, f"{p1}\n{p2}"


def _extract_sql_block(sql: str, pattern: str) -> str:
    match = re.search(pattern, sql, re.DOTALL)
    assert match is not None, f"Expected SQL block matching: {pattern}"
    return match.group(0)


def test_migrations_define_all_core_tables_triggers_and_no_pgvector() -> None:
    m1 = (REPO_ROOT / "database" / "migrations" / "0001_initial_schema.sql").read_text(encoding="utf-8").lower()
    m2 = (
        REPO_ROOT / "database" / "migrations" / "0002_auth_triggers_constraints_and_indexes.sql"
    ).read_text(encoding="utf-8").lower()
    combined = f"{m1}\n{m2}"

    for table in REQUIRED_TABLES:
        assert f"create table if not exists public.{table}" in m1, f"Missing table {table} in 0001"

    # Must use Hindsight Cloud for AI memory, never pgvector
    non_comment_sql = "\n".join(
        line for line in combined.splitlines() if not line.lstrip().startswith("--")
    )
    assert re.search(r"create\s+extension\b[^;]*\bvector\b", non_comment_sql) is None
    assert re.search(r"\bvector\s*\(", non_comment_sql) is None

    # Auth provisioning, timestamp triggers, and cross-org parent consistency guards
    assert "on_auth_user_created" in m2
    assert "public.handle_new_user" in m2
    assert "and o.is_demo = true" in m2
    assert "public.set_updated_at" in m2
    assert "public.enforce_incident_org_consistency" in m2
    assert "public.build_hindsight_bank_id" in m2


def test_rls_policies_cover_every_table_and_have_no_permissive_bypass() -> None:
    p1, p2, combined = _read_policy_sql()

    for table in REQUIRED_TABLES:
        assert f"alter table public.{table} enable row level security" in p1
        assert f"revoke all on table public.{table} from anon" in p2
        assert f"revoke all on table public.{table} from authenticated" in p2

    assert "set search_path = public, pg_temp" in p2
    assert "public.is_org_member" in p2
    assert "public.is_org_admin" in p2
    assert "public.is_org_owner" in p2

    # Never allow blanket permissive RLS policies
    assert "using (true)" not in combined
    assert "with check (true)" not in combined


def test_legacy_permissive_member_policies_are_removed() -> None:
    """All legacy FOR ALL member policies from 0001_rls_policies.sql are explicitly dropped in 0002."""
    p1, p2, _ = _read_policy_sql()

    legacy_policies = (
        ("incidents_org_member_all", "incidents"),
        ("analyses_org_member_all", "incident_analyses"),
        ("feedback_org_member_all", "incident_feedback"),
        ("memory_refs_org_member_all", "memory_references"),
    )

    for policy_name, table_name in legacy_policies:
        assert (
            re.search(
                rf'create policy "{policy_name}"\s+on public\.{table_name}\s+for all\b',
                p1,
            )
            is not None
        ), f"Expected legacy FOR ALL policy {policy_name} on public.{table_name} in 0001_rls_policies.sql"

        assert (
            re.search(
                rf'drop policy if exists "{policy_name}"\s+on public\.{table_name}\s*;',
                p2,
            )
            is not None
        ), f"0002_rls_hardening.sql must explicitly drop legacy policy {policy_name} on public.{table_name}"

        assert (
            re.search(
                rf'create policy "{policy_name}"[^;]*?\bfor all\b',
                p2,
            )
            is None
        ), f"0002_rls_hardening.sql must not recreate broad FOR ALL policy {policy_name} on public.{table_name}"

        assert (
            re.search(
                rf'create policy "[^"]+"\s+on public\.{table_name}\s+for all\b',
                p2,
            )
            is None
        ), f"0002_rls_hardening.sql must not create any broad FOR ALL policy on public.{table_name}"


def test_admin_cannot_promote_member_or_modify_owner_membership() -> None:
    """Admins can only manage 'member' rows; promotions and owner changes are owner-only."""
    _, p2, _ = _read_policy_sql()

    # Old permissive admin update policy must be dropped and never recreated
    assert 'drop policy if exists "org_members_update_admin" on public.organization_members;' in p2
    assert 'create policy "org_members_update_admin"' not in p2

    # Admin insert must allow only role = 'member'
    insert_policy = _extract_sql_block(
        p2, r'create policy "org_members_insert_admin".*?;'
    )
    assert "public.is_org_admin(organization_id)" in insert_policy
    assert "role = 'member'" in insert_policy
    assert "'admin'" not in insert_policy
    assert "'owner'" not in insert_policy

    # Direct authenticated UPDATE on organization_members is completely disabled;
    # set_org_member_role() and transfer_org_ownership() are the exclusive authenticated paths.
    assert 'drop policy if exists "org_members_update_owner" on public.organization_members;' in p2
    assert 'create policy "org_members_update_owner"' not in p2
    assert "grant select, insert, delete on table public.organization_members to authenticated;" in p2
    assert re.search(
        r"grant\s+(?:all|update)\b[^;]*\bon table public\.organization_members\s+to\s+authenticated",
        p2,
    ) is None

    # Admin delete cannot remove owners or other admins
    delete_admin_policy = _extract_sql_block(
        p2, r'create policy "org_members_delete_admin".*?;'
    )
    assert "public.is_org_admin(organization_id)" in delete_admin_policy
    assert "role = 'member'" in delete_admin_policy

    # Owner delete still cannot remove owner rows (prevents ownerless orgs)
    delete_owner_policy = _extract_sql_block(
        p2, r'create policy "org_members_delete_owner".*?;'
    )
    assert "public.is_org_owner(organization_id)" in delete_owner_policy
    assert "role <> 'owner'" in delete_owner_policy


def test_admin_cannot_modify_protected_organization_fields() -> None:
    """Column-level grants and trigger must prevent modifying is_demo, created_by, hindsight_bank_id."""
    _, p2, _ = _read_policy_sql()

    assert "grant select on table public.organizations to authenticated;" in p2
    assert "grant update (name, slug) on table public.organizations to authenticated;" in p2
    assert re.search(r"grant\s+(?:all|insert|delete|update\s+on)\s+table\s+public\.organizations\s+to\s+authenticated", p2) is None

    # Protected columns must never appear in an authenticated UPDATE grant
    org_update_grant = _extract_sql_block(
        p2, r"grant update\s*\([^)]+\)\s*on table public\.organizations to authenticated;"
    )
    for protected_col in ("id", "is_demo", "created_by", "hindsight_bank_id", "created_at"):
        assert re.search(rf"\b{protected_col}\b", org_update_grant) is None

    # Defense-in-depth trigger blocks authenticated edits to protected fields
    trigger_fn = _extract_sql_block(
        p2, r"create or replace function public\.protect_organization_immutable_fields.*?\$\$;"
    )
    for protected_col in ("new.id", "new.hindsight_bank_id", "new.created_by", "new.is_demo", "new.created_at"):
        assert protected_col in trigger_fn


def test_organization_members_keys_immutable_on_update() -> None:
    """Direct authenticated role/key UPDATEs are denied; trigger allows trusted DB roles only."""
    _, p2, _ = _read_policy_sql()

    assert "grant select, insert, delete on table public.organization_members to authenticated;" in p2
    assert re.search(
        r"grant update[^;]*on table public\.organization_members to authenticated;", p2
    ) is None

    trigger_fn = _extract_sql_block(
        p2, r"create or replace function public\.protect_org_member_immutable_columns.*?\$\$;"
    )
    assert "current_user not in ('postgres', 'supabase_admin', 'service_role')" in trigger_fn
    assert "new.id is distinct from old.id" in trigger_fn
    assert "new.organization_id is distinct from old.organization_id" in trigger_fn
    assert "new.user_id is distinct from old.user_id" in trigger_fn
    assert "new.created_at is distinct from old.created_at" in trigger_fn

    # Must never rely on user-controlled request metadata to identify trusted callers
    for forbidden_metadata in ("request.jwt", "request.headers", "raw_user_meta_data", "user_metadata"):
        assert forbidden_metadata not in p2

    # Must never grant service_role privileges to authenticated users
    assert re.search(r"grant\s+service_role\s+to\s+authenticated", p2) is None


def test_helper_function_execute_grants_restricted() -> None:
    """Membership & cross-org helpers restrict EXECUTE to authenticated/service_role; owner RPCs allow authenticated only."""
    _, p2, _ = _read_policy_sql()

    for fn_sig in (
        r"public\.is_org_member\(uuid\)",
        r"public\.is_org_admin\(uuid\)",
        r"public\.is_org_owner\(uuid\)",
        r"public\.incident_belongs_to_org\(uuid, uuid\)",
        r"public\.analysis_belongs_to_incident_and_org\(uuid, uuid, uuid\)",
        r"public\.feedback_belongs_to_incident_and_org\(uuid, uuid, uuid\)",
    ):
        assert re.search(rf"revoke all on function {fn_sig} from public, anon;", p2) is not None
        assert re.search(
            rf"grant execute on function {fn_sig} to authenticated, service_role;", p2
        ) is not None

    # Owner-only RPC workflows must revoke EXECUTE from service_role and grant ONLY to authenticated
    for owner_rpc_sig in (
        r"public\.set_org_member_role\(uuid, uuid, text\)",
        r"public\.transfer_org_ownership\(uuid, uuid\)",
    ):
        assert re.search(rf"revoke all on function {owner_rpc_sig} from public, anon, service_role;", p2) is not None
        assert re.search(rf"grant execute on function {owner_rpc_sig} to authenticated;", p2) is not None
        assert re.search(
            rf"grant execute on function {owner_rpc_sig} to [^;]*\bservice_role\b", p2
        ) is None


def test_ordinary_members_cannot_perform_admin_operations_and_cross_org_isolated() -> None:
    """Members are isolated to their org and blocked from admin-only mutations/deletes."""
    _, p2, _ = _read_policy_sql()

    # Organization updates require admin
    org_upd = _extract_sql_block(p2, r'create policy "organizations_update_admin".*?;')
    assert "public.is_org_admin(id)" in org_upd

    # Incidents: member read/insert/update scoped by org; delete restricted to org admin; org_id immutable
    inc_upd_grant = _extract_sql_block(
        p2, r"grant update\s*\([^)]+\)\s*on table public\.incidents to authenticated;"
    )
    for immutable_col in ("id", "organization_id", "created_by", "created_at"):
        assert re.search(rf"\b{immutable_col}\b", inc_upd_grant) is None
    for mutable_col in ("title", "service_name", "environment", "description", "error_logs", "status", "metadata"):
        assert re.search(rf"\b{mutable_col}\b", inc_upd_grant) is not None

    inc_trigger_fn = _extract_sql_block(
        p2, r"create or replace function public\.protect_incident_immutable_fields.*?\$\$;"
    )
    assert "current_user not in ('postgres', 'supabase_admin', 'service_role')" in inc_trigger_fn
    for immutable_col in ("new.id", "new.organization_id", "new.created_by", "new.created_at"):
        assert immutable_col in inc_trigger_fn
    assert re.search(
        r"create trigger trg_incidents_protect_immutable\s+before update on public\.incidents\s+for each row\s+execute function public\.protect_incident_immutable_fields\(\);",
        p2,
    ) is not None

    for policy_name in (
        "incidents_org_member_select",
        "incidents_org_member_insert",
        "incidents_org_member_update",
        "analyses_org_member_select",
        "analyses_org_member_insert",
        "feedback_org_member_select",
        "feedback_org_member_insert",
        "memory_refs_org_member_select",
        "memory_refs_org_member_insert",
    ):
        pol = _extract_sql_block(p2, rf'create policy "{policy_name}".*?;')
        assert "public.is_org_member(organization_id)" in pol

    for admin_del_policy in (
        "incidents_org_admin_delete",
        "analyses_org_admin_delete",
        "feedback_org_admin_delete",
        "memory_refs_org_admin_delete",
    ):
        pol = _extract_sql_block(p2, rf'create policy "{admin_del_policy}".*?;')
        assert "public.is_org_admin(organization_id)" in pol


def test_authorized_owner_workflows_and_duplicate_owner_preflight() -> None:
    """Owner workflows enforce auth.uid()/is_org_owner, and duplicate-owner preflight aborts without mutating rows."""
    _, p2, _ = _read_policy_sql()

    # Preflight check must run BEFORE creating idx_org_members_single_owner and have valid PL/pgSQL END;
    preflight_block = _extract_sql_block(
        p2, r"do \$\$.*?preflight check failed: organizations with multiple owners.*?\$\$;"
    )
    assert re.search(r"\bend;\s*\$\$;", preflight_block) is not None
    preflight_pos = p2.index(preflight_block)
    index_pos = p2.index("create unique index if not exists idx_org_members_single_owner")
    assert preflight_pos < index_pos

    assert "having count(*) > 1" in preflight_block
    assert "raise warning" in preflight_block
    assert "zero owners require manual investigation" in preflight_block
    assert "raise exception" in preflight_block
    # Preflight must never silently demote or delete existing ownership records
    assert "update " not in preflight_block
    assert "delete " not in preflight_block

    # Partial unique index prevents multiple owners per organization at storage level
    assert "on public.organization_members (organization_id)" in p2
    assert "where (role = 'owner')" in p2

    role_fn = _extract_sql_block(
        p2, r"create or replace function public\.set_org_member_role.*?\$\$;"
    )
    assert "security definer" in role_fn
    assert "set search_path = public, pg_temp" in role_fn
    assert "from public.organizations o" in role_fn
    assert "for update;" in role_fn
    assert "auth.uid() is null or target_org_id is null or not public.is_org_owner(target_org_id)" in role_fn
    assert "target_user_id is null" in role_fn
    assert "new_role is null or new_role not in ('admin', 'member')" in role_fn
    assert "current_target_role = 'owner'" in role_fn
    assert "get diagnostics affected_rows = row_count" in role_fn
    assert "if affected_rows <> 1" in role_fn
    # Must also re-verify ownership AFTER acquiring the FOR UPDATE row lock
    role_lock_pos = role_fn.index("from public.organizations o")
    role_for_update_pos = role_fn.index("for update;", role_lock_pos)
    role_recheck_pos = role_fn.index("if not public.is_org_owner(target_org_id)")
    assert role_lock_pos < role_for_update_pos < role_recheck_pos

    transfer_fn = _extract_sql_block(
        p2, r"create or replace function public\.transfer_org_ownership.*?\$\$;"
    )
    assert "security definer" in transfer_fn
    assert "set search_path = public, pg_temp" in transfer_fn
    assert "caller_id is null or target_org_id is null or not public.is_org_owner(target_org_id)" in transfer_fn
    # Must lock the organization row and re-verify ownership under the lock before mutating roles
    org_lock_pos = transfer_fn.index("from public.organizations o")
    for_update_pos = transfer_fn.index("for update;", org_lock_pos)
    recheck_pos = transfer_fn.index("if not public.is_org_owner(target_org_id)")
    mutate_pos = transfer_fn.index("update public.organization_members")
    assert org_lock_pos < for_update_pos < recheck_pos < mutate_pos

    assert "from public.organization_members om" in transfer_fn
    assert "set role = 'admin'" in transfer_fn
    assert "get diagnostics demoted_count = row_count" in transfer_fn
    assert "if demoted_count <> 1" in transfer_fn
    assert "set role = 'owner'" in transfer_fn
    assert "and role <> 'owner'" in transfer_fn
    assert "get diagnostics promoted_count = row_count" in transfer_fn
    assert "if promoted_count <> 1" in transfer_fn
    assert "if owner_count <> 1" in transfer_fn


def test_rls_hardening_columns_match_migrations() -> None:
    """Every column referenced in 0002_rls_hardening.sql grants/triggers exists in 0001/0002 migrations."""
    m1 = (REPO_ROOT / "database" / "migrations" / "0001_initial_schema.sql").read_text(encoding="utf-8").lower()
    m2 = (
        REPO_ROOT / "database" / "migrations" / "0002_auth_triggers_constraints_and_indexes.sql"
    ).read_text(encoding="utf-8").lower()
    migrations_sql = f"{m1}\n{m2}"
    _, p2, _ = _read_policy_sql()

    expected_table_columns = {
        "profiles": ("full_name", "avatar_url"),
        "organizations": ("id", "name", "slug", "hindsight_bank_id", "created_by", "is_demo", "created_at"),
        "incidents": (
            "title",
            "service_name",
            "environment",
            "description",
            "error_logs",
            "reported_severity",
            "classified_severity",
            "status",
            "metadata",
        ),
    }

    for table, cols in expected_table_columns.items():
        grant_match = re.search(
            rf"grant update\s*\(([^)]+)\)\s*on table public\.{table} to authenticated;",
            p2,
        )
        assert grant_match is not None
        granted_cols = [c.strip() for c in grant_match.group(1).split(",")]
        for col in granted_cols:
            assert col in cols, f"Unexpected granted column {col} on {table}"
            assert re.search(rf"\b{col}\b", migrations_sql) is not None, (
                f"Column {col} on {table} missing from migrations"
            )


def test_unauthorized_membership_insertion_and_cross_org_incident_references_blocked() -> None:
    """Cross-org inserts are blocked via SECURITY DEFINER helpers while valid same-org inserts remain allowed."""
    _, p2, _ = _read_policy_sql()

    # Only a single INSERT policy exists on organization_members and requires existing org admin + member role
    org_member_insert_policies = re.findall(
        r'create policy "([^"]+)"\s+on public\.organization_members for insert',
        p2,
    )
    assert org_member_insert_policies == ["org_members_insert_admin"]

    # Validate scoped SECURITY DEFINER consistency helpers (no RLS recursion, fixed search_path, tenant guard)
    for helper_name, table_ref in (
        ("incident_belongs_to_org", "from public.incidents i"),
        ("analysis_belongs_to_incident_and_org", "from public.incident_analyses a"),
        ("feedback_belongs_to_incident_and_org", "from public.incident_feedback f"),
    ):
        fn_sql = _extract_sql_block(
            p2, rf"create or replace function public\.{helper_name}.*?\$\$;"
        )
        assert "security definer" in fn_sql
        assert "set search_path = public, pg_temp" in fn_sql
        assert "public.is_org_member(target_org_id)" in fn_sql
        assert table_ref in fn_sql
        # Tenant membership check must precede existence query to prevent cross-org probing
        assert fn_sql.index("public.is_org_member(target_org_id)") < fn_sql.index(table_ref)

    # Child table INSERT grants & policies must allow legitimate same-org inserts while rejecting cross-org refs
    for child_table in ("incidents", "incident_analyses", "incident_feedback", "memory_references"):
        assert re.search(
            rf"grant select, insert, delete on table public\.{child_table} to authenticated;", p2
        ) is not None

    analyses_insert = _extract_sql_block(p2, r'create policy "analyses_org_member_insert".*?;')
    assert "public.is_org_member(organization_id)" in analyses_insert
    assert "public.incident_belongs_to_org(incident_id, organization_id)" in analyses_insert

    feedback_insert = _extract_sql_block(p2, r'create policy "feedback_org_member_insert".*?;')
    assert "public.is_org_member(organization_id)" in feedback_insert
    assert "public.incident_belongs_to_org(incident_id, organization_id)" in feedback_insert
    assert "analysis_id is null" in feedback_insert
    assert "public.analysis_belongs_to_incident_and_org(analysis_id, incident_id, organization_id)" in feedback_insert

    memory_refs_insert = _extract_sql_block(p2, r'create policy "memory_refs_org_member_insert".*?;')
    assert "public.is_org_member(organization_id)" in memory_refs_insert
    assert "public.incident_belongs_to_org(incident_id, organization_id)" in memory_refs_insert
    assert "feedback_id is null" in memory_refs_insert
    assert "public.feedback_belongs_to_incident_and_org(feedback_id, incident_id, organization_id)" in memory_refs_insert


def test_enforce_incident_org_consistency_validates_linked_analysis_and_feedback() -> None:
    """Trigger guard validates missing records and both incident_id & organization_id on linked rows."""
    m2 = (
        REPO_ROOT / "database" / "migrations" / "0002_auth_triggers_constraints_and_indexes.sql"
    ).read_text(encoding="utf-8").lower()

    guard_fn = _extract_sql_block(
        m2, r"create or replace function public\.enforce_incident_org_consistency.*?\$\$;"
    )
    assert "set search_path = public, pg_temp" in guard_fn
    assert "if not found or parent_org_id is null" in guard_fn
    assert "new.organization_id is distinct from parent_org_id" in guard_fn

    # incident_feedback -> linked analysis_id must exist and match both incident_id and organization_id
    fb_branch = _extract_sql_block(
        guard_fn, r"if tg_table_name = 'incident_feedback'.*?end if;\s*if tg_table_name = 'memory_references'"
    )
    assert "select a.incident_id, a.organization_id" in fb_branch
    assert "if not found then" in fb_branch
    assert "linked_incident_id is distinct from new.incident_id" in fb_branch
    assert "linked_org_id is distinct from new.organization_id" in fb_branch

    # memory_references -> linked feedback_id must exist and match both incident_id and organization_id
    mem_branch = _extract_sql_block(
        guard_fn, r"if tg_table_name = 'memory_references'.*?return new;"
    )
    assert "select f.incident_id, f.organization_id" in mem_branch
    assert "if not found then" in mem_branch
    assert "linked_incident_id is distinct from new.incident_id" in mem_branch
    assert "linked_org_id is distinct from new.organization_id" in mem_branch

    # All three child-table triggers remain attached BEFORE INSERT OR UPDATE
    for trig_name, table_name in (
        ("trg_incident_analyses_org_guard", "incident_analyses"),
        ("trg_incident_feedback_org_guard", "incident_feedback"),
        ("trg_memory_references_org_guard", "memory_references"),
    ):
        assert re.search(
            rf"create trigger {trig_name}\s+before insert or update on public\.{table_name}\s+for each row\s+execute function public\.enforce_incident_org_consistency\(\);",
            m2,
        ) is not None


def test_members_and_admins_blocked_from_owner_rpcs_and_migrations_non_destructive() -> None:
    """Ordinary members/admins fail is_org_owner, and migrations/policies are non-destructive and idempotent."""
    m2 = (
        REPO_ROOT / "database" / "migrations" / "0002_auth_triggers_constraints_and_indexes.sql"
    ).read_text(encoding="utf-8").lower()
    p1, p2, _ = _read_policy_sql()

    # is_org_owner strictly requires role = 'owner' (excludes 'admin' and 'member')
    owner_fn = _extract_sql_block(p2, r"create or replace function public\.is_org_owner.*?\$\$;")
    assert "and om.role = 'owner'" in owner_fn
    assert "'admin'" not in owner_fn
    assert "'member'" not in owner_fn

    # Non-destructive DDL check: no DROP TABLE, TRUNCATE, or unqualified DELETE in migrations/policies
    for sql_text in (m2, p1, p2):
        non_comment = "\n".join(
            ln for ln in sql_text.splitlines() if not ln.lstrip().startswith("--")
        )
        assert "drop table" not in non_comment
        assert "truncate " not in non_comment
        assert "delete from " not in non_comment


def test_seed_sql_and_synthetic_catalog_match_hindsight_bank_ids() -> None:
    summary = validate_datasets()
    assert summary["organizations"] >= 2
    assert summary["incidents"] >= 10
    assert len(summary["categories"]) == 8

    catalog = load_catalog()
    seed_sql = (
        REPO_ROOT / "database" / "seed" / "0001_demo_org_and_synthetic_incidents.sql"
    ).read_text(encoding="utf-8")

    for org in catalog["organizations"]:
        assert org["hindsight_bank_id"] == build_org_bank_id(org["id"])
        assert org["id"] in seed_sql
        assert org["hindsight_bank_id"] in seed_sql

    for inc in catalog["incidents"]:
        assert inc["incident_id"] in seed_sql


def test_no_privileged_keys_exposed_in_frontend_and_tracked_files_secret_clean() -> None:
    tracked_env_files = subprocess.check_output(
        ["git", "ls-files", "--", ".env", "*/.env", "*.env", "*/*.env"],
        cwd=REPO_ROOT,
        text=True,
    ).splitlines()
    assert tracked_env_files == [], f"Tracked .env files detected: {tracked_env_files}"

    findings = scan_repository()
    assert findings == []

    frontend_code_roots = [
        REPO_ROOT / "frontend" / "src",
        REPO_ROOT / "frontend" / "public",
        REPO_ROOT / "frontend" / "index.html",
        REPO_ROOT / "frontend" / ".env.example",
    ]
    forbidden_env_names = (
        "SUPABASE_SERVICE_ROLE_KEY",
        "GROQ_API_KEY",
        "HINDSIGHT_API_KEY",
    )
    for root in frontend_code_roots:
        if not root.exists():
            continue
        paths = [root] if root.is_file() else list(root.rglob("*"))
        for path in paths:
            if not path.is_file():
                continue
            try:
                content = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            lines_to_check = (
                [line for line in content.splitlines() if not line.lstrip().startswith("#")]
                if path.name == ".env.example"
                else content.splitlines()
            )
            cleaned = "\n".join(lines_to_check)
            for key_name in forbidden_env_names:
                assert key_name not in cleaned, f"Forbidden server key reference {key_name} found in {path}"


def test_proposed_0004_retention_jobs_column_grants_hide_claim_tokens() -> None:
    p4_path = REPO_ROOT / "database" / "policies" / "0004_feedback_retention_jobs_column_grants.sql"
    assert p4_path.is_file(), "Expected 0004 column grant hardening proposal SQL"
    sql = p4_path.read_text(encoding="utf-8").lower()
    assert "revoke select on table public.feedback_retention_jobs from authenticated;" in sql
    grant_block = _extract_sql_block(
        sql, r"grant select\s*\([^)]+\)\s*on table public\.feedback_retention_jobs to authenticated;"
    )
    for sensitive_col in ("claim_token", "claimed_by_worker", "lease_expires_at"):
        assert re.search(rf"\b{sensitive_col}\b", grant_block) is None
    for public_col in ("id", "organization_id", "incident_id", "feedback_id", "status", "attempt_count"):
        assert re.search(rf"\b{public_col}\b", grant_block) is not None
