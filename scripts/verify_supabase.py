"""Verify Supabase connectivity, schema, migration status, and RLS enforcement safely.

Read-only checks only:
- Never applies migrations automatically.
- Never prints or logs secret values.
- Reports exact missing environment variables when unconfigured.
- Generates a manual Migration Execution Checklist when migrations are pending or unverified.
"""

from __future__ import annotations

import argparse
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from urllib.parse import urlparse

import httpx

REPO_ROOT = Path(__file__).resolve().parents[1]

TABLE_COLUMN_SPEC: dict[str, str] = {
    "profiles": "id,email,full_name,avatar_url,created_at,updated_at",
    "organizations": "id,name,slug,hindsight_bank_id,created_by,created_at,updated_at",
    "organization_members": "id,organization_id,user_id,role,created_at",
    "incidents": (
        "id,organization_id,created_by,title,service_name,environment,"
        "description,error_logs,reported_severity,classified_severity,status,metadata,created_at,updated_at"
    ),
    "incident_analyses": (
        "id,incident_id,organization_id,severity,summary,root_cause_hypotheses,"
        "recommended_actions,recalled_memories,evidence_references,memory_enabled,"
        "analysis_status,warnings,model_used,created_at"
    ),
    "incident_feedback": (
        "id,incident_id,analysis_id,organization_id,submitted_by,outcome,"
        "confirmed_root_cause,successful_fix,failed_fixes,recommendation_helpful,"
        "engineer_notes,retained_in_memory,created_at"
    ),
    "memory_references": (
        "id,organization_id,incident_id,feedback_id,bank_id,operation,"
        "hindsight_document_id,verified,summary,metadata,created_at"
    ),
    "feedback_retention_jobs": (
        "id,organization_id,incident_id,feedback_id,idempotency_key,"
        "hindsight_document_id,status,attempt_count,last_error,"
        "memory_reference_id,created_at,updated_at"
    ),
}
REQUIRED_TABLES = tuple(TABLE_COLUMN_SPEC.keys())

MIGRATION_CHECKLIST = [
    ("database/migrations/0001_initial_schema.sql", "Core relational tables & base indexes"),
    (
        "database/migrations/0002_auth_triggers_constraints_and_indexes.sql",
        "is_demo flag, updated_at triggers, cross-org guard, on_auth_user_created, indexes",
    ),
    (
        "database/migrations/0003_feedback_retention_jobs.sql",
        "Durable feedback retention jobs table, indexes & consistency trigger",
    ),
    (
        "database/migrations/0004_atomic_feedback_retention_rpc.sql",
        "Proposed atomic lease-fenced complete_feedback_retention_job_atomic RPC (service_role only)",
    ),
    (
        "database/migrations/0005_incident_idempotency_keys.sql",
        "Proposed incident_idempotency_keys table and create_incident_idempotent RPC (service_role only)",
    ),
    (
        "database/policies/0002_rls_hardening.sql",
        "Enable RLS on all 7 core tables, pin search_path, revoke anon, harden policies (supersedes 0001_rls_policies.sql)",
    ),
    (
        "database/policies/0003_feedback_retention_jobs_rls.sql",
        "Enable RLS & service_role/authenticated grants on feedback_retention_jobs",
    ),
    (
        "database/policies/0004_feedback_retention_jobs_column_grants.sql",
        "Proposed: restrict authenticated SELECT on feedback_retention_jobs (exclude claim_token/worker/lease columns; avoid select=*)",
    ),
    (
        "database/policies/0005_incidents_forensic_column_grants.sql",
        "Proposed: restrict authenticated SELECT on incidents (exclude forensic description/error_logs; avoid select=*)",
    ),
    ("database/seed/0001_demo_org_and_synthetic_incidents.sql", "Optional idempotent synthetic demo seed"),
]


COLUMN_GRANT_CHECKS = (
    (
        "feedback_retention_jobs",
        "claim_token,claimed_by_worker,lease_expires_at",
        "0004_feedback_retention_jobs_column_grants.sql",
    ),
    (
        "incidents",
        "description,error_logs",
        "0005_incidents_forensic_column_grants.sql",
    ),
)


IDEMPOTENCY_TABLE = "incident_idempotency_keys"
IDEMPOTENCY_TABLE_COLUMNS = (
    "id,organization_id,idempotency_key,request_fingerprint,"
    "incident_id,created_by,expires_at,created_at,updated_at"
)

RPC_CHECKS = (
    (
        "complete_feedback_retention_job_atomic",
        {
            "p_job_id": "00000000-0000-0000-0000-000000000000",
            "p_organization_id": "00000000-0000-0000-0000-000000000000",
            "p_incident_id": "00000000-0000-0000-0000-000000000000",
            "p_feedback_id": "00000000-0000-0000-0000-000000000000",
            "p_claim_token": "",
            "p_bank_id": "sentinel-verify",
            "p_hindsight_document_id": "verify-only",
            "p_verified": False,
            "p_summary": "verify-only",
        },
        "stale_worker_claim",
        "0004_atomic_feedback_retention_rpc.sql",
    ),
    (
        "create_incident_idempotent",
        {
            "p_user_id": None,
            "p_organization_id": None,
            "p_idempotency_key": "verify-only",
            "p_request_fingerprint": "0" * 64,
            "p_title": "verify-only",
            "p_service_name": "verify-only",
            "p_environment": "development",
            "p_description": "verify-only check",
            "p_error_logs": "verify-only",
        },
        "forbidden:",
        "0005_incident_idempotency_keys.sql",
    ),
)


@dataclass
class AccessCheckResult:
    target: str
    role: str
    status: str  # OK | BLOCKED_PROPERLY | MISSING | POLICY_MISSING | PRIVILEGE_TOO_BROAD | PRIVILEGE_DENIED | UNAVAILABLE | INCONCLUSIVE
    detail: str


@dataclass
class ColumnGrantCheckResult:
    table: str
    policy_file: str
    status: str  # BLOCKED_PROPERLY | POLICY_MISSING | UNAVAILABLE | INCONCLUSIVE
    detail: str


@dataclass
class SupabaseVerificationReport:
    missing_env_vars: list[str] = field(default_factory=list)
    project_host: str = ""
    url_reachable: bool = False
    anon_auth_accepted: bool = False
    service_auth_accepted: bool = False
    tables_verified: list[str] = field(default_factory=list)
    missing_or_incomplete_tables: list[str] = field(default_factory=list)
    migration_0002_present: bool = False
    idempotency_table_verified: bool = False
    rls_verified_tables: list[str] = field(default_factory=list)
    rls_failed_tables: list[str] = field(default_factory=list)
    column_grant_checks: list[ColumnGrantCheckResult] = field(default_factory=list)
    idempotency_access_checks: list[AccessCheckResult] = field(default_factory=list)
    rpc_checks: list[AccessCheckResult] = field(default_factory=list)
    required_auth_checks_missing: bool = False
    failures: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _load_env_file(path: Path) -> None:
    """Populate missing os.environ entries from a local .env file without overwriting."""
    if not path.is_file():
        return
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def _is_placeholder(value: str, markers: Iterable[str]) -> bool:
    lowered = value.strip().lower()
    if not lowered:
        return True
    return any(marker in lowered for marker in markers)


def print_migration_checklist(pending_reason: str) -> None:
    print("\nManual Migration Execution Checklist (requires explicit approval):")
    print(f"  Reason: {pending_reason}")
    for idx, (rel_path, desc) in enumerate(MIGRATION_CHECKLIST, start=1):
        print(f"  [ ] Step {idx}: Run {rel_path} ({desc})")


def _classify_column_grant_response(
    *,
    table: str,
    policy_file: str,
    resp: httpx.Response,
) -> ColumnGrantCheckResult:
    """Classify an authenticated PostgREST probe against restricted columns without exposing tokens."""
    code = ""
    try:
        body = resp.json()
        if isinstance(body, dict):
            code = str(body.get("code") or "").strip()
    except ValueError:
        body = None

    if resp.status_code == 403 or code == "42501":
        return ColumnGrantCheckResult(
            table=table,
            policy_file=policy_file,
            status="BLOCKED_PROPERLY",
            detail=f"Authenticated role denied access to restricted columns (HTTP {resp.status_code}{f', {code}' if code else ''}).",
        )
    if resp.status_code == 200:
        return ColumnGrantCheckResult(
            table=table,
            policy_file=policy_file,
            status="POLICY_MISSING",
            detail=f"Authenticated role could SELECT restricted columns on '{table}' — apply {policy_file}.",
        )
    if resp.status_code == 401:
        return ColumnGrantCheckResult(
            table=table,
            policy_file=policy_file,
            status="INCONCLUSIVE",
            detail="Test member JWT was rejected (HTTP 401); supply a fresh SUPABASE_TEST_MEMBER_JWT.",
        )
    return ColumnGrantCheckResult(
        table=table,
        policy_file=policy_file,
        status="INCONCLUSIVE",
        detail=f"Unexpected HTTP {resp.status_code}{f' ({code})' if code else ''} while probing '{table}'.",
    )


def verify_authenticated_column_grants(
    client: httpx.Client,
    *,
    url: str,
    anon_key: str,
    member_jwt: str,
) -> list[ColumnGrantCheckResult]:
    """Opt-in negative check verifying `authenticated` cannot read restricted columns directly."""
    results: list[ColumnGrantCheckResult] = []
    if not member_jwt or _is_placeholder(member_jwt, ("your_test_jwt", "jwt_here")):
        for table, _cols, policy_file in COLUMN_GRANT_CHECKS:
            results.append(
                ColumnGrantCheckResult(
                    table=table,
                    policy_file=policy_file,
                    status="UNAVAILABLE",
                    detail=(
                        "SUPABASE_TEST_MEMBER_JWT not provided; service-role schema checks do NOT "
                        "prove authenticated column-grant restrictions."
                    ),
                )
            )
        return results

    auth_headers = {
        "apikey": anon_key,
        "Authorization": f"Bearer {member_jwt}",
    }
    for table, cols, policy_file in COLUMN_GRANT_CHECKS:
        try:
            resp = client.get(
                f"{url}/rest/v1/{table}?select={cols}&limit=1",
                headers=auth_headers,
            )
            results.append(
                _classify_column_grant_response(
                    table=table,
                    policy_file=policy_file,
                    resp=resp,
                )
            )
        except httpx.HTTPError as exc:
            results.append(
                ColumnGrantCheckResult(
                    table=table,
                    policy_file=policy_file,
                    status="INCONCLUSIVE",
                    detail=f"Network error during column-grant probe on '{table}': {type(exc).__name__}",
                )
            )
    return results


def _extract_response_error_code_and_message(resp: httpx.Response) -> tuple[str, str]:
    try:
        body = resp.json()
    except ValueError:
        return "", ""
    if not isinstance(body, dict):
        return "", ""
    code = str(body.get("code") or "").strip().upper()
    message = str(body.get("message") or "").strip()
    return code, message


def _classify_denied_table_response(
    *,
    table: str,
    role: str,
    resp: httpx.Response,
) -> AccessCheckResult:
    code, _msg = _extract_response_error_code_and_message(resp)
    if resp.status_code == 403 or code == "42501" or (role == "anon" and resp.status_code == 401):
        return AccessCheckResult(
            target=table,
            role=role,
            status="BLOCKED_PROPERLY",
            detail=f"{role} denied direct access to '{table}' (HTTP {resp.status_code}{f', {code}' if code else ''}).",
        )
    if resp.status_code == 200:
        return AccessCheckResult(
            target=table,
            role=role,
            status="POLICY_MISSING",
            detail=f"{role} was allowed direct SELECT on internal table '{table}' (HTTP 200).",
        )
    if role == "authenticated" and resp.status_code == 401:
        return AccessCheckResult(
            target=table,
            role=role,
            status="INCONCLUSIVE",
            detail="Test member JWT was rejected (HTTP 401); supply a fresh SUPABASE_TEST_MEMBER_JWT.",
        )
    return AccessCheckResult(
        target=table,
        role=role,
        status="INCONCLUSIVE",
        detail=f"Unexpected HTTP {resp.status_code}{f' ({code})' if code else ''} for {role} on '{table}'.",
    )


def verify_idempotency_table_and_grants(
    client: httpx.Client,
    *,
    url: str,
    anon_key: str,
    service_key: str,
    member_jwt: str,
) -> tuple[bool, list[AccessCheckResult]]:
    """Verify `incident_idempotency_keys` exists for service_role and is denied to anon/authenticated."""
    results: list[AccessCheckResult] = []
    table_exists = False
    if service_key and not _is_placeholder(service_key, ("your_supabase_service_role_key",)):
        try:
            svc_resp = client.get(
                f"{url}/rest/v1/{IDEMPOTENCY_TABLE}?select={IDEMPOTENCY_TABLE_COLUMNS}&limit=0",
                headers={"apikey": service_key, "Authorization": f"Bearer {service_key}"},
            )
            if svc_resp.status_code == 200:
                table_exists = True
                results.append(
                    AccessCheckResult(
                        target=IDEMPOTENCY_TABLE,
                        role="service_role",
                        status="OK",
                        detail=f"Internal table '{IDEMPOTENCY_TABLE}' and expected columns verified.",
                    )
                )
            else:
                code, msg = _extract_response_error_code_and_message(svc_resp)
                results.append(
                    AccessCheckResult(
                        target=IDEMPOTENCY_TABLE,
                        role="service_role",
                        status="MISSING",
                        detail=(
                            f"Internal table '{IDEMPOTENCY_TABLE}' check returned HTTP {svc_resp.status_code}"
                            f"{f' ({code}: {msg})' if code or msg else ''} — apply 0005_incident_idempotency_keys.sql."
                        ),
                    )
                )
        except httpx.HTTPError as exc:
            results.append(
                AccessCheckResult(
                    target=IDEMPOTENCY_TABLE,
                    role="service_role",
                    status="INCONCLUSIVE",
                    detail=f"Network error checking '{IDEMPOTENCY_TABLE}': {type(exc).__name__}",
                )
            )

    if anon_key and not _is_placeholder(anon_key, ("your_supabase_anon_key",)):
        try:
            anon_resp = client.get(
                f"{url}/rest/v1/{IDEMPOTENCY_TABLE}?select=id&limit=1",
                headers={"apikey": anon_key, "Authorization": f"Bearer {anon_key}"},
            )
            results.append(
                _classify_denied_table_response(
                    table=IDEMPOTENCY_TABLE,
                    role="anon",
                    resp=anon_resp,
                )
            )
        except httpx.HTTPError as exc:
            results.append(
                AccessCheckResult(
                    target=IDEMPOTENCY_TABLE,
                    role="anon",
                    status="INCONCLUSIVE",
                    detail=f"Network error probing '{IDEMPOTENCY_TABLE}' as anon: {type(exc).__name__}",
                )
            )

        if not member_jwt or _is_placeholder(member_jwt, ("your_test_jwt", "jwt_here")):
            results.append(
                AccessCheckResult(
                    target=IDEMPOTENCY_TABLE,
                    role="authenticated",
                    status="UNAVAILABLE",
                    detail="SUPABASE_TEST_MEMBER_JWT not provided; cannot verify authenticated denial.",
                )
            )
        else:
            try:
                auth_resp = client.get(
                    f"{url}/rest/v1/{IDEMPOTENCY_TABLE}?select=id&limit=1",
                    headers={"apikey": anon_key, "Authorization": f"Bearer {member_jwt}"},
                )
                results.append(
                    _classify_denied_table_response(
                        table=IDEMPOTENCY_TABLE,
                        role="authenticated",
                        resp=auth_resp,
                    )
                )
            except httpx.HTTPError as exc:
                results.append(
                    AccessCheckResult(
                        target=IDEMPOTENCY_TABLE,
                        role="authenticated",
                        status="INCONCLUSIVE",
                        detail=f"Network error probing '{IDEMPOTENCY_TABLE}' as authenticated: {type(exc).__name__}",
                    )
                )

    return table_exists, results


def _classify_rpc_probe_response(
    *,
    rpc_name: str,
    role: str,
    expected_guard_marker: str,
    migration_file: str,
    resp: httpx.Response,
) -> AccessCheckResult:
    code, msg = _extract_response_error_code_and_message(resp)
    lowered = msg.lower()
    is_missing = code == "PGRST202" or "could not find the function" in lowered or resp.status_code == 404
    is_perm_denied = "permission denied for function" in lowered or (
        code == "42501" and expected_guard_marker not in lowered
    )

    if role == "service_role":
        if is_missing:
            return AccessCheckResult(
                target=f"rpc/{rpc_name}",
                role=role,
                status="MISSING",
                detail=f"RPC '{rpc_name}' not found — apply {migration_file}.",
            )
        if expected_guard_marker in lowered:
            return AccessCheckResult(
                target=f"rpc/{rpc_name}",
                role=role,
                status="OK",
                detail=f"RPC '{rpc_name}' exists, matches signature, and executed non-mutating guard as service_role.",
            )
        if is_perm_denied or resp.status_code in (401, 403):
            return AccessCheckResult(
                target=f"rpc/{rpc_name}",
                role=role,
                status="PRIVILEGE_DENIED",
                detail=f"service_role cannot execute RPC '{rpc_name}' (HTTP {resp.status_code}{f', {code}' if code else ''}).",
            )
        return AccessCheckResult(
            target=f"rpc/{rpc_name}",
            role=role,
            status="INCONCLUSIVE",
            detail=f"Unexpected response probing RPC '{rpc_name}' as service_role (HTTP {resp.status_code}{f', {code}' if code else ''}).",
        )

    # Non-privileged callers (anon / authenticated) must NEVER be able to execute internal RPCs.
    if is_missing:
        return AccessCheckResult(
            target=f"rpc/{rpc_name}",
            role=role,
            status="MISSING",
            detail=f"RPC '{rpc_name}' not found — apply {migration_file}.",
        )
    if is_perm_denied or (role == "anon" and resp.status_code == 401) or (
        resp.status_code == 403 and expected_guard_marker not in lowered
    ):
        return AccessCheckResult(
            target=f"rpc/{rpc_name}",
            role=role,
            status="BLOCKED_PROPERLY",
            detail=f"{role} denied EXECUTE on internal RPC '{rpc_name}'.",
        )
    if expected_guard_marker in lowered or resp.status_code == 200:
        return AccessCheckResult(
            target=f"rpc/{rpc_name}",
            role=role,
            status="PRIVILEGE_TOO_BROAD",
            detail=f"{role} was able to EXECUTE internal RPC '{rpc_name}' — revoke EXECUTE from {role} immediately.",
        )
    if role == "authenticated" and resp.status_code == 401:
        return AccessCheckResult(
            target=f"rpc/{rpc_name}",
            role=role,
            status="INCONCLUSIVE",
            detail="Test member JWT was rejected (HTTP 401); supply a fresh SUPABASE_TEST_MEMBER_JWT.",
        )
    return AccessCheckResult(
        target=f"rpc/{rpc_name}",
        role=role,
        status="INCONCLUSIVE",
        detail=f"Unexpected HTTP {resp.status_code}{f' ({code})' if code else ''} probing RPC '{rpc_name}' as {role}.",
    )


def verify_rpcs_and_privileges(
    client: httpx.Client,
    *,
    url: str,
    anon_key: str,
    service_key: str,
    member_jwt: str,
) -> list[AccessCheckResult]:
    """Run non-mutating sentinel RPC probes verifying existence and service_role-only EXECUTE."""
    results: list[AccessCheckResult] = []
    for rpc_name, payload, guard_marker, migration_file in RPC_CHECKS:
        endpoint = f"{url}/rest/v1/rpc/{rpc_name}"
        if service_key and not _is_placeholder(service_key, ("your_supabase_service_role_key",)):
            try:
                resp = client.post(
                    endpoint,
                    headers={"apikey": service_key, "Authorization": f"Bearer {service_key}"},
                    json=payload,
                )
                results.append(
                    _classify_rpc_probe_response(
                        rpc_name=rpc_name,
                        role="service_role",
                        expected_guard_marker=guard_marker,
                        migration_file=migration_file,
                        resp=resp,
                    )
                )
            except httpx.HTTPError as exc:
                results.append(
                    AccessCheckResult(
                        target=f"rpc/{rpc_name}",
                        role="service_role",
                        status="INCONCLUSIVE",
                        detail=f"Network error probing RPC '{rpc_name}' as service_role: {type(exc).__name__}",
                    )
                )

        if anon_key and not _is_placeholder(anon_key, ("your_supabase_anon_key",)):
            try:
                resp = client.post(
                    endpoint,
                    headers={"apikey": anon_key, "Authorization": f"Bearer {anon_key}"},
                    json=payload,
                )
                results.append(
                    _classify_rpc_probe_response(
                        rpc_name=rpc_name,
                        role="anon",
                        expected_guard_marker=guard_marker,
                        migration_file=migration_file,
                        resp=resp,
                    )
                )
            except httpx.HTTPError as exc:
                results.append(
                    AccessCheckResult(
                        target=f"rpc/{rpc_name}",
                        role="anon",
                        status="INCONCLUSIVE",
                        detail=f"Network error probing RPC '{rpc_name}' as anon: {type(exc).__name__}",
                    )
                )

            if not member_jwt or _is_placeholder(member_jwt, ("your_test_jwt", "jwt_here")):
                results.append(
                    AccessCheckResult(
                        target=f"rpc/{rpc_name}",
                        role="authenticated",
                        status="UNAVAILABLE",
                        detail="SUPABASE_TEST_MEMBER_JWT not provided; cannot verify authenticated EXECUTE denial.",
                    )
                )
            else:
                try:
                    resp = client.post(
                        endpoint,
                        headers={"apikey": anon_key, "Authorization": f"Bearer {member_jwt}"},
                        json=payload,
                    )
                    results.append(
                        _classify_rpc_probe_response(
                            rpc_name=rpc_name,
                            role="authenticated",
                            expected_guard_marker=guard_marker,
                            migration_file=migration_file,
                            resp=resp,
                        )
                    )
                except httpx.HTTPError as exc:
                    results.append(
                        AccessCheckResult(
                            target=f"rpc/{rpc_name}",
                            role="authenticated",
                            status="INCONCLUSIVE",
                            detail=f"Network error probing RPC '{rpc_name}' as authenticated: {type(exc).__name__}",
                        )
                    )
    return results


def verify_supabase_live(timeout: float = 10.0) -> SupabaseVerificationReport:
    """Run safe, read-only Supabase connectivity, schema, and RLS checks."""
    _load_env_file(REPO_ROOT / "backend" / ".env")
    _load_env_file(REPO_ROOT / ".env")

    report = SupabaseVerificationReport()
    url = os.environ.get("SUPABASE_URL", "").strip().rstrip("/")
    anon_key = os.environ.get("SUPABASE_ANON_KEY", "").strip()
    service_key = os.environ.get("SUPABASE_SERVICE_ROLE_KEY", "").strip()
    member_jwt = os.environ.get("SUPABASE_TEST_MEMBER_JWT", "").strip()

    url_ok = not _is_placeholder(url, ("your-project-ref", "example.com"))
    anon_ok = not _is_placeholder(anon_key, ("your_supabase_anon_key",))
    service_ok = not _is_placeholder(service_key, ("your_supabase_service_role_key",))

    if not url_ok:
        report.missing_env_vars.append("SUPABASE_URL")
    if not anon_ok:
        report.missing_env_vars.append("SUPABASE_ANON_KEY")
    if not service_ok:
        report.missing_env_vars.append("SUPABASE_SERVICE_ROLE_KEY")

    if not url_ok or not (anon_ok or service_ok):
        return report

    report.project_host = urlparse(url).hostname or ""

    with httpx.Client(timeout=timeout) as client:
        # 1. Reachability + Auth health
        auth_apikey = anon_key if anon_ok else service_key
        try:
            health_resp = client.get(f"{url}/auth/v1/health", headers={"apikey": auth_apikey})
            if health_resp.status_code < 400:
                report.url_reachable = True
            else:
                report.failures.append(f"Auth health endpoint returned HTTP {health_resp.status_code}")
        except httpx.HTTPError as exc:
            report.failures.append(f"Supabase URL unreachable: {type(exc).__name__}")
            return report

        # 2. Verify ANON key acceptance via /auth/v1/settings
        if anon_ok:
            try:
                settings_resp = client.get(
                    f"{url}/auth/v1/settings",
                    headers={"apikey": anon_key, "Authorization": f"Bearer {anon_key}"},
                )
                if settings_resp.status_code == 200:
                    report.anon_auth_accepted = True
                else:
                    report.failures.append(
                        f"SUPABASE_ANON_KEY rejected by /auth/v1/settings (HTTP {settings_resp.status_code})"
                    )
            except httpx.HTTPError as exc:
                report.failures.append(f"Anon auth check failed: {type(exc).__name__}")

        # 3. Verify SERVICE_ROLE key acceptance + PostgREST PostgreSQL schema
        if service_ok:
            svc_headers = {
                "apikey": service_key,
                "Authorization": f"Bearer {service_key}",
            }
            try:
                admin_resp = client.get(
                    f"{url}/auth/v1/admin/users?per_page=1",
                    headers=svc_headers,
                )
                if admin_resp.status_code == 200:
                    report.service_auth_accepted = True
                else:
                    report.failures.append(
                        f"SUPABASE_SERVICE_ROLE_KEY rejected by /auth/v1/admin/users (HTTP {admin_resp.status_code})"
                    )
            except httpx.HTTPError as exc:
                report.failures.append(f"Service-role auth check failed: {type(exc).__name__}")

            for table, cols in TABLE_COLUMN_SPEC.items():
                try:
                    resp = client.get(
                        f"{url}/rest/v1/{table}?select={cols}&limit=0",
                        headers=svc_headers,
                    )
                    if resp.status_code == 200:
                        report.tables_verified.append(table)
                    else:
                        report.missing_or_incomplete_tables.append(table)
                        detail = ""
                        try:
                            payload = resp.json()
                            if isinstance(payload, dict) and (payload.get("code") or payload.get("message")):
                                code = str(payload.get("code") or "").strip()
                                msg = str(payload.get("message") or "").strip()
                                detail = f" ({code}: {msg})" if code else f" ({msg})"
                        except ValueError:
                            detail = ""
                        report.failures.append(
                            f"Table/columns check for '{table}' returned HTTP {resp.status_code}{detail}"
                        )
                except httpx.HTTPError as exc:
                    report.missing_or_incomplete_tables.append(table)
                    report.failures.append(f"Table '{table}' request failed: {type(exc).__name__}")

            # Check 0002 migration column `is_demo` on organizations
            try:
                m2_resp = client.get(
                    f"{url}/rest/v1/organizations?select=id,is_demo,hindsight_bank_id&limit=5",
                    headers=svc_headers,
                )
                if m2_resp.status_code == 200:
                    report.migration_0002_present = True
                    for org_row in m2_resp.json():
                        expected = f"sentinel-org-{org_row['id']}"
                        if org_row.get("hindsight_bank_id") != expected:
                            report.warnings.append(
                                f"Organization {org_row['id']} has non-standard hindsight_bank_id"
                            )
                else:
                    report.migration_0002_present = False
                    report.warnings.append(
                        f"Migration 0002 marker (organizations.is_demo) not present (HTTP {m2_resp.status_code})."
                    )
            except httpx.HTTPError as exc:
                report.warnings.append(f"Migration 0002 check failed: {type(exc).__name__}")

        # 4. Read-only RLS check across ALL 7 tenant-sensitive tables using unauthenticated anon key
        if anon_ok:
            anon_headers = {
                "apikey": anon_key,
                "Authorization": f"Bearer {anon_key}",
            }
            for table in REQUIRED_TABLES:
                try:
                    rls_resp = client.get(
                        f"{url}/rest/v1/{table}?select=id&limit=1",
                        headers=anon_headers,
                    )
                    if rls_resp.status_code in (401, 403):
                        report.rls_verified_tables.append(table)
                    elif rls_resp.status_code == 200 and rls_resp.json() == []:
                        report.rls_verified_tables.append(table)
                    else:
                        report.rls_failed_tables.append(table)
                        report.failures.append(
                            f"RLS check failed on '{table}': anon received HTTP {rls_resp.status_code} with rows"
                        )
                except httpx.HTTPError as exc:
                    report.rls_failed_tables.append(table)
                    report.failures.append(f"RLS check on '{table}' failed: {type(exc).__name__}")

            # 5. Opt-in authenticated JWT negative check for restricted columns (0004 & 0005).
            # Never logs or echoes SUPABASE_TEST_MEMBER_JWT.
            report.column_grant_checks = verify_authenticated_column_grants(
                client,
                url=url,
                anon_key=anon_key,
                member_jwt=member_jwt,
            )
            for col_check in report.column_grant_checks:
                if col_check.status == "POLICY_MISSING":
                    report.failures.append(col_check.detail)
                elif col_check.status == "UNAVAILABLE":
                    report.required_auth_checks_missing = True
                    report.warnings.append(
                        f"Column-grant check [{col_check.table}]: {col_check.status} — {col_check.detail}"
                    )
                elif col_check.status == "INCONCLUSIVE":
                    report.warnings.append(
                        f"Column-grant check [{col_check.table}]: {col_check.status} — {col_check.detail}"
                    )

        # 6. Verify internal table `incident_idempotency_keys` (0005) and anon/authenticated denial.
        idem_ok, idem_checks = verify_idempotency_table_and_grants(
            client,
            url=url,
            anon_key=anon_key if anon_ok else "",
            service_key=service_key if service_ok else "",
            member_jwt=member_jwt,
        )
        report.idempotency_table_verified = idem_ok
        report.idempotency_access_checks = idem_checks
        for check in idem_checks:
            if check.status in ("MISSING", "POLICY_MISSING", "PRIVILEGE_TOO_BROAD", "PRIVILEGE_DENIED"):
                report.failures.append(check.detail)
            elif check.status == "UNAVAILABLE":
                report.required_auth_checks_missing = True
                report.warnings.append(f"{check.target} [{check.role}]: {check.status} — {check.detail}")
            elif check.status == "INCONCLUSIVE":
                report.warnings.append(f"{check.target} [{check.role}]: {check.status} — {check.detail}")

        # 7. Verify both SECURITY DEFINER RPCs (0004 & 0005) exist and are service_role-only.
        report.rpc_checks = verify_rpcs_and_privileges(
            client,
            url=url,
            anon_key=anon_key if anon_ok else "",
            service_key=service_key if service_ok else "",
            member_jwt=member_jwt,
        )
        for check in report.rpc_checks:
            if check.status in ("MISSING", "POLICY_MISSING", "PRIVILEGE_TOO_BROAD", "PRIVILEGE_DENIED"):
                report.failures.append(check.detail)
            elif check.status == "UNAVAILABLE":
                report.required_auth_checks_missing = True
                report.warnings.append(f"{check.target} [{check.role}]: {check.status} — {check.detail}")
            elif check.status == "INCONCLUSIVE":
                report.warnings.append(f"{check.target} [{check.role}]: {check.status} — {check.detail}")

    return report


def check_supabase(require_live: bool = False, timeout: float = 10.0) -> int:
    report = verify_supabase_live(timeout=timeout)

    print("Supabase Configuration Check:")
    for var_name in ("SUPABASE_URL", "SUPABASE_ANON_KEY", "SUPABASE_SERVICE_ROLE_KEY"):
        status = "MISSING / PLACEHOLDER" if var_name in report.missing_env_vars else "configured (redacted)"
        print(f"  {var_name:<26} {status}")

    if report.missing_env_vars and (
        "SUPABASE_URL" in report.missing_env_vars
        or (
            "SUPABASE_ANON_KEY" in report.missing_env_vars
            and "SUPABASE_SERVICE_ROLE_KEY" in report.missing_env_vars
        )
    ):
        print(
            "BLOCKED: Missing required Supabase credentials: "
            + ", ".join(report.missing_env_vars)
        )
        print_migration_checklist("Live Supabase database has not been verified yet.")
        return 1 if require_live else 0

    print(f"  URL Reachable (/auth/v1/health): {'PASS' if report.url_reachable else 'FAIL'}")
    if report.project_host:
        print(f"  Target Project Host:             {report.project_host}")
    if "SUPABASE_ANON_KEY" not in report.missing_env_vars:
        print(f"  Anon Auth (/auth/v1/settings):   {'PASS' if report.anon_auth_accepted else 'FAIL'}")
    if "SUPABASE_SERVICE_ROLE_KEY" not in report.missing_env_vars:
        print(f"  Service Role Auth (/admin/users): {'PASS' if report.service_auth_accepted else 'FAIL'}")
        print(f"  Tables verified (0001+0003):     {len(report.tables_verified)}/{len(REQUIRED_TABLES)}")
        print(f"  Migration 0002 (is_demo):        {'PASS' if report.migration_0002_present else 'PENDING'}")
    if "SUPABASE_ANON_KEY" not in report.missing_env_vars:
        print(f"  RLS anon isolation verified:     {len(report.rls_verified_tables)}/{len(REQUIRED_TABLES)} tables")
        if report.column_grant_checks:
            print("  Authenticated Column-Grant Negative Checks (opt-in via SUPABASE_TEST_MEMBER_JWT):")
            for col_check in report.column_grant_checks:
                print(f"    - {col_check.table:<25} {col_check.status}: {col_check.detail}")
            print(
                "  NOTE: Service-role schema checks do NOT verify authenticated column restrictions. "
                "Once 0004/0005 column grants are applied, authenticated callers must NOT use select=*."
            )

    if report.idempotency_access_checks:
        print("  Idempotency Table Checks (0005):")
        for check in report.idempotency_access_checks:
            print(f"    - {check.target} [{check.role}]: {check.status} — {check.detail}")
    if report.rpc_checks:
        print("  RPC Existence & EXECUTE Privilege Checks (0004 & 0005):")
        for check in report.rpc_checks:
            print(f"    - {check.target} [{check.role}]: {check.status} — {check.detail}")

    for warning in report.warnings:
        print(f"  WARNING: {warning}")

    if report.missing_or_incomplete_tables or not report.migration_0002_present or not report.idempotency_table_verified:
        print_migration_checklist("One or more schema migrations/columns/RPCs are pending.")

    if report.failures:
        print("Supabase verification FAILED:")
        for item in report.failures:
            print(f"  - {item}")
        return 1

    if report.missing_env_vars:
        print(
            "Partial verification completed; missing optional/required env vars: "
            + ", ".join(report.missing_env_vars)
        )
        return 1 if require_live else 0

    if report.required_auth_checks_missing:
        print(
            "INCOMPLETE: Required authenticated negative checks (SUPABASE_TEST_MEMBER_JWT) were not executed."
        )
        return 1 if require_live else 0

    if any(
        check.status == "INCONCLUSIVE"
        for check in (
            *report.column_grant_checks,
            *report.idempotency_access_checks,
            *report.rpc_checks,
        )
    ):
        print("INCOMPLETE: One or more live security verification checks were INCONCLUSIVE.")
        return 1 if require_live else 0

    print("Supabase connectivity, schema, RPC privileges, and RLS verification PASSED.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify Supabase connectivity, schema, and RLS status.")
    parser.add_argument(
        "--require-live",
        action="store_true",
        help="Exit non-zero if Supabase credentials are missing, unreachable, or verification fails.",
    )
    args = parser.parse_args()
    return check_supabase(require_live=args.require_live)


if __name__ == "__main__":
    sys.exit(main())
