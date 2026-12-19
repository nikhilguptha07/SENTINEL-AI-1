"""Opt-in live provider integration verification (@pytest.mark.live).

Run explicitly with ``pytest -m live -v`` when real credentials exist in local
``.env`` files or CI secrets. Never mocks provider responses, never logs
credentials, and skips cleanly with exact missing variable names when unconfigured.
"""

from __future__ import annotations

import logging
import os
import re
import socket
import sys
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

import httpx
import pytest

from memory import (
    HindsightMemoryClient,
    MemoryOperationStatus,
    RecallQuery,
    build_org_bank_id,
    recall_similar_incidents,
)
from scripts.verify_supabase import (
    REQUIRED_TABLES,
    _is_placeholder,
    _load_env_file,
    verify_supabase_live,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
_LOGGER = logging.getLogger(__name__)

# Explicit reviewed allowlist of approved non-production Supabase project references.
# Keep empty by default so mutating live RLS tests never execute against an unreviewed
# or production Supabase project without an explicit, reviewed configuration change.
APPROVED_NON_PROD_SUPABASE_PROJECT_REFS: frozenset[str] = frozenset()
_SUPABASE_HOST_RE = re.compile(r"^([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)\.supabase\.co$")
_ALLOWED_NON_PROD_TEST_ENVS = frozenset({"test", "staging", "development", "local"})
_PLACEHOLDER_REF_MARKERS = ("your-project", "placeholder", "changeme", "example")


@dataclass(frozen=True)
class LiveRLSMutationConfig:
    """Validated non-production configuration for mutating live RLS checks."""

    supabase_url: str
    project_ref: str
    anon_key: str
    org_id: str
    owner_jwt: str
    admin_jwt: str
    member_jwt: str
    configured_owner_id: str = ""
    configured_admin_id: str = ""
    configured_member_id: str = ""


def extract_supabase_project_ref(supabase_url: str) -> str:
    """Parse ``supabase_url`` and return the validated ``<project-ref>`` from ``<ref>.supabase.co``."""
    cleaned = supabase_url.strip()
    if not cleaned:
        pytest.fail("Missing required SUPABASE_URL for mutating live RLS check.")
    if any(ch.isspace() for ch in cleaned):
        pytest.fail("Invalid SUPABASE_URL: URL must not contain whitespace or control characters.")

    parsed = urlparse(cleaned)
    if parsed.scheme.lower() != "https" or parsed.username or parsed.password:
        pytest.fail(
            "Invalid SUPABASE_URL: expected https://<project-ref>.supabase.co without credentials."
        )
    if (
        parsed.port is not None
        or (parsed.path not in ("", "/"))
        or parsed.params
        or parsed.query
        or parsed.fragment
    ):
        pytest.fail(
            "Invalid SUPABASE_URL: expected base https://<project-ref>.supabase.co origin only."
        )

    hostname = (parsed.hostname or "").lower()
    if parsed.netloc.lower() != hostname:
        pytest.fail(
            "Invalid SUPABASE_URL: expected canonical <project-ref>.supabase.co host without trailing dot or port."
        )

    match = _SUPABASE_HOST_RE.fullmatch(hostname)
    if not match:
        pytest.fail(
            "Invalid or non-Supabase SUPABASE_URL hostname: expected <project-ref>.supabase.co."
        )

    project_ref = match.group(1)
    if any(marker in project_ref for marker in _PLACEHOLDER_REF_MARKERS):
        pytest.fail("SUPABASE_URL contains a placeholder project reference.")
    return project_ref


def validate_live_rls_mutation_environment(
    approved_refs: frozenset[str] | None = None,
) -> LiveRLSMutationConfig:
    """Fail safely unless an explicit, approved non-production Supabase test environment is active."""
    app_env = os.environ.get("APP_ENV", "").strip().lower()
    test_env = os.environ.get("SUPABASE_TEST_ENVIRONMENT", "").strip().lower()
    if app_env == "production" or test_env == "production":
        pytest.fail(
            "Refusing to run mutating live RLS role-matrix test in a production environment."
        )

    if os.environ.get("SUPABASE_TEST_ALLOW_MUTATIONS", "").strip().lower() != "true":
        pytest.skip(
            "Set SUPABASE_TEST_ALLOW_MUTATIONS=true on an isolated non-production test project "
            "to run live RLS role-matrix mutation checks."
        )

    if test_env not in _ALLOWED_NON_PROD_TEST_ENVS:
        pytest.fail(
            "Unsafe SUPABASE_TEST_ENVIRONMENT: must be explicitly set to one of "
            "'test', 'staging', 'development', or 'local'."
        )

    raw_url = os.environ.get("SUPABASE_URL", "").strip()
    extracted_ref = extract_supabase_project_ref(raw_url)
    url = f"https://{extracted_ref}.supabase.co"

    configured_ref = os.environ.get("SUPABASE_TEST_PROJECT_REF", "").strip().lower()
    if not configured_ref:
        pytest.fail(
            "Missing required SUPABASE_TEST_PROJECT_REF for mutating live RLS check."
        )
    if configured_ref != extracted_ref:
        pytest.fail(
            "SUPABASE_URL project reference does not match SUPABASE_TEST_PROJECT_REF."
        )

    allowlist = APPROVED_NON_PROD_SUPABASE_PROJECT_REFS if approved_refs is None else approved_refs
    if not allowlist or configured_ref not in allowlist:
        pytest.fail(
            "SUPABASE_TEST_PROJECT_REF is not present in APPROVED_NON_PROD_SUPABASE_PROJECT_REFS; "
            "refusing mutating live RLS check."
        )

    anon_key = os.environ.get("SUPABASE_ANON_KEY", "").strip()
    org_id = os.environ.get("SUPABASE_TEST_ORG_ID", "").strip()
    owner_jwt = os.environ.get("SUPABASE_TEST_OWNER_JWT", "").strip()
    admin_jwt = os.environ.get("SUPABASE_TEST_ADMIN_JWT", "").strip()
    member_jwt = os.environ.get("SUPABASE_TEST_MEMBER_JWT", "").strip()

    required = {
        "SUPABASE_ANON_KEY": "" if _is_placeholder(anon_key, ("your_supabase_anon_key",)) else anon_key,
        "SUPABASE_TEST_ORG_ID": org_id,
        "SUPABASE_TEST_OWNER_JWT": owner_jwt,
        "SUPABASE_TEST_ADMIN_JWT": admin_jwt,
        "SUPABASE_TEST_MEMBER_JWT": member_jwt,
    }
    missing = [name for name, val in required.items() if not val]
    if missing:
        pytest.skip(
            "Live RLS role-matrix regression check requires configured non-production test env vars: "
            + ", ".join(missing)
        )

    return LiveRLSMutationConfig(
        supabase_url=url,
        project_ref=configured_ref,
        anon_key=anon_key,
        org_id=org_id,
        owner_jwt=owner_jwt,
        admin_jwt=admin_jwt,
        member_jwt=member_jwt,
        configured_owner_id=os.environ.get("SUPABASE_TEST_OWNER_USER_ID", "").strip(),
        configured_admin_id=os.environ.get("SUPABASE_TEST_ADMIN_USER_ID", "").strip(),
        configured_member_id=os.environ.get("SUPABASE_TEST_MEMBER_USER_ID", "").strip(),
    )


def _ensure_env_loaded() -> None:
    _load_env_file(REPO_ROOT / "backend" / ".env")
    _load_env_file(REPO_ROOT / ".env")


def _resolve_hindsight_url() -> str:
    return (
        os.environ.get("HINDSIGHT_BASE_URL", "").strip()
        or "https://api.hindsight.vectorize.io"
    ).rstrip("/")


@pytest.mark.live
def test_live_supabase_connectivity_auth_schema_and_rls() -> None:
    """Verify live Supabase URL reachability, auth keys, schema tables, and RLS isolation."""
    _ensure_env_loaded()
    report = verify_supabase_live(timeout=15.0)
    if report.missing_env_vars:
        pytest.skip(
            "Missing required Supabase environment variable(s): "
            + ", ".join(report.missing_env_vars)
        )

    assert report.url_reachable is True, f"Supabase URL unreachable: {report.failures}"
    assert report.anon_auth_accepted is True, f"Anon key rejected: {report.failures}"
    assert report.service_auth_accepted is True, f"Service role key rejected: {report.failures}"
    assert report.tables_verified == list(REQUIRED_TABLES), (
        f"Missing or incomplete tables: {report.missing_or_incomplete_tables} ({report.failures})"
    )
    assert report.migration_0002_present is True, (
        "Migration 0002 (organizations.is_demo) has not been applied on target Supabase project."
    )
    assert report.rls_failed_tables == [], f"RLS check failed on tables: {report.rls_failed_tables}"
    assert report.rls_verified_tables == list(REQUIRED_TABLES)
    assert report.failures == [], f"Supabase verification failures: {report.failures}"


@pytest.mark.live
def test_live_supabase_cross_org_isolation_with_user_tokens() -> None:
    """Verify two distinct authenticated users cannot read each other's org incidents."""
    _ensure_env_loaded()
    url = os.environ.get("SUPABASE_URL", "").strip().rstrip("/")
    anon_key = os.environ.get("SUPABASE_ANON_KEY", "").strip()
    user_a_jwt = os.environ.get("SUPABASE_TEST_USER_A_JWT", "").strip()
    user_b_jwt = os.environ.get("SUPABASE_TEST_USER_B_JWT", "").strip()

    missing: list[str] = []
    if _is_placeholder(url, ("your-project-ref", "example.com")):
        missing.append("SUPABASE_URL")
    if _is_placeholder(anon_key, ("your_supabase_anon_key",)):
        missing.append("SUPABASE_ANON_KEY")
    if not user_a_jwt:
        missing.append("SUPABASE_TEST_USER_A_JWT")
    if not user_b_jwt:
        missing.append("SUPABASE_TEST_USER_B_JWT")
    if missing:
        pytest.skip(
            "Cross-org JWT isolation test requires configured test credentials: "
            + ", ".join(missing)
        )

    canary_org_b_incident_id = "8a1c6f42-3b7e-4b64-9a41-61f49a7f2101"
    with httpx.Client(timeout=15.0) as client:
        resp_a = client.get(
            f"{url}/rest/v1/incidents?id=eq.{canary_org_b_incident_id}&select=id,organization_id",
            headers={"apikey": anon_key, "Authorization": f"Bearer {user_a_jwt}"},
        )
        assert resp_a.status_code == 200, f"Unexpected status for User A query: {resp_a.status_code}"
        assert resp_a.json() == [], "Cross-organization leak: User A retrieved Org B canary incident"

        resp_b = client.get(
            f"{url}/rest/v1/incidents?id=eq.{canary_org_b_incident_id}&select=id,organization_id",
            headers={"apikey": anon_key, "Authorization": f"Bearer {user_b_jwt}"},
        )
        assert resp_b.status_code == 200, f"Unexpected status for User B query: {resp_b.status_code}"


@pytest.mark.live
def test_live_rls_role_matrix_and_column_restrictions() -> None:
    """Verify live RLS & column-level privilege guards on an explicit non-prod test org."""
    _ensure_env_loaded()
    cfg = validate_live_rls_mutation_environment()
    url = cfg.supabase_url
    anon_key = cfg.anon_key
    org_id = cfg.org_id
    owner_jwt = cfg.owner_jwt
    admin_jwt = cfg.admin_jwt
    member_jwt = cfg.member_jwt
    configured_member_id = cfg.configured_member_id
    configured_admin_id = cfg.configured_admin_id
    configured_owner_id = cfg.configured_owner_id

    def _headers(jwt: str) -> dict[str, str]:
        return {
            "apikey": anon_key,
            "Authorization": f"Bearer {jwt}",
            "Content-Type": "application/json",
            "Prefer": "return=representation",
        }

    def _fetch_jwt_user_id(client: httpx.Client, jwt: str, label: str) -> str:
        resp = client.get(
            f"{url}/auth/v1/user",
            headers={"apikey": anon_key, "Authorization": f"Bearer {jwt}"},
        )
        assert resp.status_code == 200, f"Failed to verify {label} JWT via /auth/v1/user (HTTP {resp.status_code})"
        uid = str(resp.json().get("id") or "").strip()
        assert uid, f"{label} JWT did not resolve to a valid Supabase user id"
        return uid

    def _get_member_role(client: httpx.Client, jwt: str, user_id: str) -> str:
        resp = client.get(
            f"{url}/rest/v1/organization_members?organization_id=eq.{org_id}&user_id=eq.{user_id}&select=user_id,role",
            headers=_headers(jwt),
        )
        assert resp.status_code == 200, f"Failed to query membership for {user_id}: HTTP {resp.status_code}"
        rows = resp.json()
        assert len(rows) == 1, f"Expected membership row for {user_id} in org {org_id}, found {len(rows)}"
        return str(rows[0]["role"])

    def _assert_permission_denied(resp: httpx.Response, *, allow_empty_200: bool) -> None:
        if resp.status_code in (401, 403):
            return
        if resp.status_code == 400:
            try:
                body = resp.json()
            except ValueError:
                body = {}
            pg_code = str(body.get("code") or "").strip()
            detail_text = " ".join(
                str(body.get(k) or "") for k in ("message", "details", "hint")
            ).lower()
            is_pg_perm_error = pg_code == "42501" or (
                "permission denied" in detail_text
                or "row-level security" in detail_text
            )
            assert is_pg_perm_error, (
                f"Expected PostgreSQL permission-denial error for HTTP 400, got code={pg_code!r}: {body}"
            )
            return
        if allow_empty_200 and resp.status_code == 200:
            assert resp.json() == [], f"Expected zero modified rows on denied mutation, got {resp.json()}"
            return
        pytest.fail(f"Expected authorization rejection, got HTTP {resp.status_code}: {resp.text[:300]}")

    with httpx.Client(timeout=15.0) as client:
        # Verify owner, admin, and member JWT identities and confirm distinct test accounts
        owner_uid = _fetch_jwt_user_id(client, owner_jwt, "owner")
        admin_uid = _fetch_jwt_user_id(client, admin_jwt, "admin")
        member_uid = _fetch_jwt_user_id(client, member_jwt, "member")
        assert len({owner_uid, admin_uid, member_uid}) == 3, (
            "Owner, admin, and member test JWTs must belong to three distinct users."
        )
        if configured_owner_id:
            assert owner_uid == configured_owner_id, "SUPABASE_TEST_OWNER_JWT does not match SUPABASE_TEST_OWNER_USER_ID"
        if configured_admin_id:
            assert admin_uid == configured_admin_id, "SUPABASE_TEST_ADMIN_JWT does not match SUPABASE_TEST_ADMIN_USER_ID"
        if configured_member_id:
            assert member_uid == configured_member_id, "SUPABASE_TEST_MEMBER_JWT does not match SUPABASE_TEST_MEMBER_USER_ID"

        # Verify target organization and all three membership roles exist before any tests run
        # (prevents negative PATCH/DELETE tests from silently passing on missing rows)
        org_check = client.get(
            f"{url}/rest/v1/organizations?id=eq.{org_id}&select=id,name,is_demo,hindsight_bank_id,created_by",
            headers=_headers(owner_jwt),
        )
        assert org_check.status_code == 200 and len(org_check.json()) == 1, (
            f"Target test organization {org_id} does not exist or owner lacks access"
        )
        initial_org = org_check.json()[0]
        initial_org_name = initial_org["name"]
        assert initial_org["is_demo"] is True, (
            "Refusing mutations: SUPABASE_TEST_ORG_ID must identify a demo organization."
        )

        assert _get_member_role(client, owner_jwt, owner_uid) == "owner"
        assert _get_member_role(client, admin_jwt, admin_uid) == "admin"
        assert _get_member_role(client, member_jwt, member_uid) == "member"

        # 1. Admin cannot promote a member to admin
        prom = client.patch(
            f"{url}/rest/v1/organization_members?organization_id=eq.{org_id}&user_id=eq.{member_uid}",
            headers=_headers(admin_jwt),
            json={"role": "admin"},
        )
        _assert_permission_denied(prom, allow_empty_200=True)
        assert _get_member_role(client, owner_jwt, member_uid) == "member"

        # 2. Admin cannot demote or delete an owner
        demote_owner = client.patch(
            f"{url}/rest/v1/organization_members?organization_id=eq.{org_id}&user_id=eq.{owner_uid}",
            headers=_headers(admin_jwt),
            json={"role": "member"},
        )
        _assert_permission_denied(demote_owner, allow_empty_200=True)
        assert _get_member_role(client, owner_jwt, owner_uid) == "owner"

        del_owner = client.delete(
            f"{url}/rest/v1/organization_members?organization_id=eq.{org_id}&user_id=eq.{owner_uid}",
            headers=_headers(admin_jwt),
        )
        _assert_permission_denied(del_owner, allow_empty_200=True)
        assert _get_member_role(client, owner_jwt, owner_uid) == "owner"

        # 3. Admin cannot modify protected organization fields
        for protected_payload in (
            {"is_demo": False},
            {"hindsight_bank_id": "sentinel-org-tampered"},
            {"created_by": member_uid},
        ):
            org_patch = client.patch(
                f"{url}/rest/v1/organizations?id=eq.{org_id}",
                headers=_headers(admin_jwt),
                json=protected_payload,
            )
            _assert_permission_denied(org_patch, allow_empty_200=False)

        org_verify = client.get(
            f"{url}/rest/v1/organizations?id=eq.{org_id}&select=id,name,is_demo,hindsight_bank_id,created_by",
            headers=_headers(owner_jwt),
        )
        assert org_verify.status_code == 200 and org_verify.json() == [initial_org]

        # 4. Admin cannot change organization_members.organization_id or user_id
        for key_payload in (
            {"organization_id": str(uuid.uuid4())},
            {"user_id": str(uuid.uuid4())},
        ):
            key_patch = client.patch(
                f"{url}/rest/v1/organization_members?organization_id=eq.{org_id}&user_id=eq.{member_uid}",
                headers=_headers(admin_jwt),
                json=key_payload,
            )
            _assert_permission_denied(key_patch, allow_empty_200=False)
        assert _get_member_role(client, owner_jwt, member_uid) == "member"

        # 5. Ordinary member cannot perform admin-only operations
        member_org_patch = client.patch(
            f"{url}/rest/v1/organizations?id=eq.{org_id}",
            headers=_headers(member_jwt),
            json={"name": "Unauthorized Member Rename"},
        )
        _assert_permission_denied(member_org_patch, allow_empty_200=True)
        org_after = client.get(
            f"{url}/rest/v1/organizations?id=eq.{org_id}&select=name",
            headers=_headers(owner_jwt),
        )
        assert org_after.status_code == 200 and org_after.json()[0]["name"] == initial_org_name

        # 6. Authorized owner workflow succeeds cleanly, with guaranteed restoration in finally
        try:
            owner_prom = client.post(
                f"{url}/rest/v1/rpc/set_org_member_role",
                headers=_headers(owner_jwt),
                json={
                    "target_org_id": org_id,
                    "target_user_id": member_uid,
                    "new_role": "admin",
                },
            )
            assert owner_prom.status_code == 200
            assert _get_member_role(client, owner_jwt, member_uid) == "admin"
        finally:
            owner_restore = client.post(
                f"{url}/rest/v1/rpc/set_org_member_role",
                headers=_headers(owner_jwt),
                json={
                    "target_org_id": org_id,
                    "target_user_id": member_uid,
                    "new_role": "member",
                },
            )
            assert owner_restore.status_code == 200, (
                f"Failed to restore test member {member_uid} back to 'member': HTTP {owner_restore.status_code}"
            )
            assert _get_member_role(client, owner_jwt, member_uid) == "member"


@pytest.mark.live
def test_live_hindsight_auth_health_and_memory_roundtrip() -> None:
    """Verify live Hindsight Cloud authentication, isolated test bank retain, recall, and cleanup."""
    _ensure_env_loaded()
    api_key = os.environ.get("HINDSIGHT_API_KEY", "").strip()
    if _is_placeholder(api_key, ("your_hindsight_api_key",)):
        pytest.skip("Missing required environment variable: HINDSIGHT_API_KEY")

    base_url = _resolve_hindsight_url()
    hindsight_sdk = pytest.importorskip(
        "hindsight_client",
        reason="hindsight-client package not installed (install with: pip install -e .)",
    )

    test_org_id = f"sentinel-live-test-{int(time.time())}-{uuid.uuid4().hex[:8]}"
    bank_id = build_org_bank_id(test_org_id)
    assert bank_id.startswith("sentinel-org-sentinel-live-test-")

    # Memory OFF must bypass Hindsight cleanly without remote calls
    disabled = recall_similar_incidents(
        RecallQuery(organization_id=test_org_id, query="synthetic check", memory_enabled=False)
    )
    assert disabled.status == MemoryOperationStatus.SKIPPED_DISABLED
    assert disabled.memories == []

    unique_marker = f"SYNTHETIC_VERIFICATION_{uuid.uuid4().hex[:12]}"
    synthetic_content = (
        f"[{unique_marker}] Synthetic verification record for payment-service: "
        "HikariPool-1 timeout resolved by closing leaked transaction context."
    )

    client = HindsightMemoryClient(api_key=api_key, base_url=base_url, timeout=30.0)
    sdk = hindsight_sdk.Hindsight(base_url=base_url, api_key=api_key, timeout=30.0)
    try:
        # 1. Version / health verification when supported
        if hasattr(sdk, "get_version"):
            version_info = sdk.get_version()
            assert version_info is not None

        # 2. Ensure isolated test bank exists when supported
        if hasattr(sdk, "create_bank"):
            sdk.create_bank(bank_id=bank_id, name=f"SENTINEL Integration Test {test_org_id}")

        # 3. Retain uniquely identified synthetic test memory
        retain_resp = sdk.retain(
            bank_id=bank_id,
            content=synthetic_content,
            context="integration_verification",
            document_id=f"doc-{unique_marker}",
            tags=["synthetic:true", "service:payment-service", "verified:true"],
            metadata={"synthetic": "true", "marker": unique_marker},
        )
        assert retain_resp.success is True
        assert retain_resp.bank_id == bank_id
        assert retain_resp.items_count >= 1

        # 4. Recall and verify returned content (allow brief eventual consistency)
        # Hindsight's default 'concise' retain extraction normalizes RecallResult.text and strips
        # arbitrary prefixes like [SYNTHETIC_VERIFICATION_...], while preserving document_id,
        # metadata['marker'], and the verbatim chunk text when include_chunks=True is requested.
        expected_doc_id = f"doc-{unique_marker}"
        recalled_result_texts: list[str] = []
        recalled_chunk_texts: list[str] = []
        matched_result = False
        matched_chunk_marker = False
        for _attempt in range(3):
            recall_resp = sdk.recall(
                bank_id=bank_id,
                query=f"{unique_marker} payment-service HikariPool-1 timeout",
                tags=["synthetic:true", "service:payment-service"],
                tags_match="all_strict",
                include_chunks=True,
            )
            raw_items = getattr(recall_resp, "results", None) or []
            chunks_map = getattr(recall_resp, "chunks", None) or {}
            resp_fields = (
                sorted(type(recall_resp).model_fields.keys())
                if hasattr(type(recall_resp), "model_fields")
                else sorted(k for k in vars(recall_resp).keys() if not k.startswith("_"))
            )
            _LOGGER.info(
                "Hindsight recall attempt=%d resp_type=%s fields=%s results=%d chunks=%d",
                _attempt + 1,
                type(recall_resp).__name__,
                resp_fields,
                len(raw_items),
                len(chunks_map),
            )
            recalled_result_texts = [
                str(getattr(item, "text", None) or getattr(item, "content", "") or "")
                for item in raw_items
            ]
            recalled_chunk_texts = [
                str(getattr(chunk, "text", None) or getattr(chunk, "content", "") or "")
                for chunk in chunks_map.values()
            ]
            matched_result = any(
                getattr(item, "document_id", None) == expected_doc_id
                and (getattr(item, "metadata", None) or {}).get("marker") == unique_marker
                and "HikariPool-1" in str(getattr(item, "text", None) or "")
                for item in raw_items
            )
            matched_chunk_marker = any(
                unique_marker in text for text in recalled_chunk_texts + recalled_result_texts
            )
            if matched_result and matched_chunk_marker:
                break
            time.sleep(2.0)

        assert matched_result, (
            f"Expected recalled RecallResult with document_id={expected_doc_id!r}, "
            f"metadata['marker']={unique_marker!r}, and HikariPool-1 text in results "
            f"(received {len(recalled_result_texts)} results)"
        )
        assert matched_chunk_marker, (
            f"Expected unique marker {unique_marker} in recalled Hindsight chunks/results"
        )
    finally:
        # Clean up dedicated test bank only if SDK exposes safe deletion
        if bank_id.startswith("sentinel-org-sentinel-live-test-") and hasattr(sdk, "delete_bank"):
            try:
                sdk.delete_bank(bank_id)
            except Exception:
                pass
        if hasattr(sdk, "close"):
            try:
                sdk.close()
            except Exception:
                pass
        _ = client


@pytest.mark.live
def test_live_groq_auth_model_completion_and_error_handling() -> None:
    """Verify Groq authentication, model availability, minimal completion, and error handling."""
    _ensure_env_loaded()
    api_key = os.environ.get("GROQ_API_KEY", "").strip()
    if _is_placeholder(api_key, ("your_groq_api_key",)):
        pytest.skip("Missing required environment variable: GROQ_API_KEY")

    model = os.environ.get("GROQ_MODEL", "openai/gpt-oss-120b").strip() or "openai/gpt-oss-120b"
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }

    with httpx.Client(timeout=20.0) as client:
        # 1. Verify auth & configured model availability
        models_resp = client.get("https://api.groq.com/openai/v1/models", headers=headers)
        assert models_resp.status_code == 200, (
            f"Groq authentication/models check failed with HTTP {models_resp.status_code}"
        )
        available_ids = {item.get("id") for item in models_resp.json().get("data", [])}
        assert model in available_ids, f"Configured GROQ_MODEL '{model}' not found in available models"

        # 2. Minimal token completion (never logs key or prompt content)
        comp_resp = client.post(
            "https://api.groq.com/openai/v1/chat/completions",
            headers=headers,
            json={
                "model": model,
                "messages": [{"role": "user", "content": "Reply with OK."}],
                "max_tokens": 256,
                "temperature": 0,
            },
        )
        assert comp_resp.status_code == 200, (
            f"Groq completion request failed with HTTP {comp_resp.status_code}"
        )
        choices = comp_resp.json().get("choices") or []
        assert len(choices) >= 1, "Groq completion response returned no choices."
        first_choice = choices[0]
        finish_reason = first_choice.get("finish_reason")
        raw_content = (first_choice.get("message") or {}).get("content")
        content = raw_content.strip() if isinstance(raw_content, str) else ""
        assert len(content) >= 1, (
            f"Groq completion returned empty visible message content (finish_reason={finish_reason!r})."
        )

        # 3. Invalid-credential error handling check
        bad_resp = client.get(
            "https://api.groq.com/openai/v1/models",
            headers={"Authorization": "Bearer invalid-api-key-for-auth-check"},
        )
        assert bad_resp.status_code in (401, 403)


def _set_valid_non_prod_env(
    monkeypatch: pytest.MonkeyPatch,
    *,
    project_ref: str = "nonprodtestref01",
    supabase_url: str | None = None,
) -> None:
    resolved_url = supabase_url if supabase_url is not None else f"https://{project_ref}.supabase.co"
    for key in (
        "APP_ENV",
        "SUPABASE_TEST_ENVIRONMENT",
        "SUPABASE_TEST_ALLOW_MUTATIONS",
        "SUPABASE_URL",
        "SUPABASE_TEST_PROJECT_REF",
        "SUPABASE_ANON_KEY",
        "SUPABASE_TEST_ORG_ID",
        "SUPABASE_TEST_OWNER_JWT",
        "SUPABASE_TEST_ADMIN_JWT",
        "SUPABASE_TEST_MEMBER_JWT",
        "SUPABASE_TEST_OWNER_USER_ID",
        "SUPABASE_TEST_ADMIN_USER_ID",
        "SUPABASE_TEST_MEMBER_USER_ID",
    ):
        monkeypatch.delenv(key, raising=False)

    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("SUPABASE_TEST_ENVIRONMENT", "test")
    monkeypatch.setenv("SUPABASE_TEST_ALLOW_MUTATIONS", "true")
    monkeypatch.setenv("SUPABASE_URL", resolved_url)
    monkeypatch.setenv("SUPABASE_TEST_PROJECT_REF", project_ref)
    monkeypatch.setenv("SUPABASE_ANON_KEY", "test-anon-public-key")
    monkeypatch.setenv("SUPABASE_TEST_ORG_ID", "550e8400-e29b-41d4-a716-446655440000")
    monkeypatch.setenv("SUPABASE_TEST_OWNER_JWT", "test-owner-token")
    monkeypatch.setenv("SUPABASE_TEST_ADMIN_JWT", "test-admin-token")
    monkeypatch.setenv("SUPABASE_TEST_MEMBER_JWT", "test-member-token")


def test_rls_guard_rejects_missing_project_ref(monkeypatch: pytest.MonkeyPatch) -> None:
    _set_valid_non_prod_env(monkeypatch)
    monkeypatch.delenv("SUPABASE_TEST_PROJECT_REF")

    with pytest.raises(pytest.fail.Exception, match="SUPABASE_TEST_PROJECT_REF"):
        validate_live_rls_mutation_environment(approved_refs=frozenset({"nonprodtestref01"}))


def test_rls_guard_rejects_project_ref_mismatch(monkeypatch: pytest.MonkeyPatch) -> None:
    _set_valid_non_prod_env(monkeypatch, project_ref="nonprodtestref01")
    monkeypatch.setenv("SUPABASE_URL", "https://differentref99.supabase.co")

    with pytest.raises(pytest.fail.Exception, match="does not match SUPABASE_TEST_PROJECT_REF"):
        validate_live_rls_mutation_environment(
            approved_refs=frozenset({"nonprodtestref01", "differentref99"})
        )


@pytest.mark.parametrize(
    "bad_url",
    [
        "not-a-url",
        "http://nonprodtestref01.supabase.co",
        "https://supabase.co",
        "https://nested.nonprodtestref01.supabase.co",
        "https://nonprodtestref01-.supabase.co",
        "https://-nonprodtestref01.supabase.co",
        "https://nonprodtestref01.supabase.co.",
        "https://nonprodtestref01.supabase.co:8443",
        "https://user:pass@nonprodtestref01.supabase.co",
        "https://nonprodtestref01.supabase.co/rest/v1",
        "https://nonprodtestref01.supabase.co/;matrix",
        "https://nonprodtestref01.supabase.co?x=1",
        "https://nonprodtestref01\n.supabase.co",
        "https://your-project-ref.supabase.co",
    ],
)
def test_rls_guard_rejects_invalid_supabase_url_hostname(
    monkeypatch: pytest.MonkeyPatch,
    bad_url: str,
) -> None:
    _set_valid_non_prod_env(monkeypatch, supabase_url=bad_url)

    with pytest.raises(pytest.fail.Exception):
        validate_live_rls_mutation_environment(approved_refs=frozenset({"nonprodtestref01"}))


def test_rls_guard_rejects_non_supabase_hostname(monkeypatch: pytest.MonkeyPatch) -> None:
    _set_valid_non_prod_env(monkeypatch, supabase_url="https://attacker.example.com")

    with pytest.raises(pytest.fail.Exception, match="non-Supabase"):
        validate_live_rls_mutation_environment(approved_refs=frozenset({"nonprodtestref01"}))


def test_rls_guard_rejects_unapproved_or_empty_allowlist(monkeypatch: pytest.MonkeyPatch) -> None:
    _set_valid_non_prod_env(monkeypatch, project_ref="nonprodtestref01")

    # Default repository allowlist is empty and must refuse execution
    assert APPROVED_NON_PROD_SUPABASE_PROJECT_REFS == frozenset()
    with pytest.raises(pytest.fail.Exception, match="APPROVED_NON_PROD_SUPABASE_PROJECT_REFS"):
        validate_live_rls_mutation_environment()

    # Non-empty allowlist that excludes the configured ref must also refuse
    with pytest.raises(pytest.fail.Exception, match="APPROVED_NON_PROD_SUPABASE_PROJECT_REFS"):
        validate_live_rls_mutation_environment(approved_refs=frozenset({"otherapprovedref"}))


def test_rls_guard_accepts_approved_non_prod_project_and_blocks_http_on_unsafe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set_valid_non_prod_env(monkeypatch, project_ref="nonprodtestref01")
    current_mod = sys.modules[__name__]
    monkeypatch.setattr(
        current_mod,
        "APPROVED_NON_PROD_SUPABASE_PROJECT_REFS",
        frozenset({"nonprodtestref01"}),
    )

    cfg = validate_live_rls_mutation_environment()
    assert cfg.project_ref == "nonprodtestref01"
    assert cfg.supabase_url == "https://nonprodtestref01.supabase.co"

    # Verify unsafe config aborts BEFORE any httpx.Client call is constructed
    monkeypatch.setattr(current_mod, "_ensure_env_loaded", lambda: None)
    monkeypatch.setenv("SUPABASE_TEST_PROJECT_REF", "mismatchedref")

    def _forbid_http(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("httpx.Client must not be called when environment guard fails")

    monkeypatch.setattr(httpx, "Client", _forbid_http)
    with pytest.raises(pytest.fail.Exception, match="does not match SUPABASE_TEST_PROJECT_REF"):
        test_live_rls_role_matrix_and_column_restrictions()


def test_rls_guard_rejects_production_app_env(monkeypatch: pytest.MonkeyPatch) -> None:
    _set_valid_non_prod_env(monkeypatch, project_ref="nonprodtestref01")
    monkeypatch.setenv("APP_ENV", "production")

    with pytest.raises(pytest.fail.Exception, match="production environment"):
        validate_live_rls_mutation_environment(approved_refs=frozenset({"nonprodtestref01"}))


def test_rls_guard_skips_and_blocks_http_without_mutation_opt_in(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set_valid_non_prod_env(monkeypatch, project_ref="nonprodtestref01")
    monkeypatch.delenv("SUPABASE_TEST_ALLOW_MUTATIONS", raising=False)
    monkeypatch.setattr(sys.modules[__name__], "_ensure_env_loaded", lambda: None)

    def _forbid_http(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("httpx.Client must not be called without SUPABASE_TEST_ALLOW_MUTATIONS=true")

    monkeypatch.setattr(httpx, "Client", _forbid_http)
    with pytest.raises(pytest.skip.Exception, match="SUPABASE_TEST_ALLOW_MUTATIONS=true"):
        test_live_rls_role_matrix_and_column_restrictions()


def _install_mock_supabase_env(
    monkeypatch: pytest.MonkeyPatch,
    *,
    fail_after_promotion: bool = False,
) -> tuple[dict[str, str], list[str], str]:
    """Configure an approved synthetic non-prod env and block real sockets via mocked httpx.Client."""
    _set_valid_non_prod_env(monkeypatch, project_ref="nonprodtestref01")
    current_mod = sys.modules[__name__]
    monkeypatch.setattr(
        current_mod,
        "APPROVED_NON_PROD_SUPABASE_PROJECT_REFS",
        frozenset({"nonprodtestref01"}),
    )
    monkeypatch.setattr(current_mod, "_ensure_env_loaded", lambda: None)

    org_id = "550e8400-e29b-41d4-a716-446655440000"
    owner_uid = "11111111-1111-4111-8111-111111111111"
    admin_uid = "22222222-2222-4222-8222-222222222222"
    member_uid = "33333333-3333-4333-8333-333333333333"
    uid_map = {
        "Bearer test-owner-token": owner_uid,
        "Bearer test-admin-token": admin_uid,
        "Bearer test-member-token": member_uid,
    }
    member_roles = {
        owner_uid: "owner",
        admin_uid: "admin",
        member_uid: "member",
    }
    org_row = {
        "id": org_id,
        "name": "Demo Sandbox Org",
        "is_demo": True,
        "hindsight_bank_id": f"sentinel-org-{org_id}",
        "created_by": owner_uid,
    }
    rpc_history: list[str] = []
    state = {"inject_post_promotion_mismatch": False}

    class _FakeResponse:
        def __init__(self, status_code: int, payload: object) -> None:
            self.status_code = status_code
            self._payload = payload
            self.text = str(payload)

        def json(self) -> object:
            return self._payload

    class _FakeHTTPClient:
        def __init__(self, **_kwargs: object) -> None:
            pass

        def __enter__(self) -> "_FakeHTTPClient":
            return self

        def __exit__(self, *_args: object) -> None:
            return None

        def get(self, url: str, headers: dict[str, str]) -> _FakeResponse:
            assert url.startswith("https://nonprodtestref01.supabase.co/")
            if url.endswith("/auth/v1/user"):
                return _FakeResponse(200, {"id": uid_map[headers["Authorization"]]})
            if "/rest/v1/organizations?" in url:
                return _FakeResponse(200, [dict(org_row)])
            if "/rest/v1/organization_members?" in url:
                uid = url.split("user_id=eq.", 1)[1].split("&", 1)[0]
                if state["inject_post_promotion_mismatch"] and uid == member_uid and member_roles[uid] == "admin":
                    return _FakeResponse(200, [{"user_id": uid, "role": "unexpected_role"}])
                return _FakeResponse(200, [{"user_id": uid, "role": member_roles[uid]}])
            return _FakeResponse(404, {"message": "unexpected path"})

        def patch(self, url: str, headers: dict[str, str], json: dict[str, object]) -> _FakeResponse:
            if "/rest/v1/organizations?" in url:
                if headers["Authorization"] == "Bearer test-admin-token":
                    return _FakeResponse(403, {"code": "42501", "message": "permission denied for table organizations"})
                return _FakeResponse(200, [])
            if "/rest/v1/organization_members?" in url:
                if "organization_id" in json or "user_id" in json:
                    return _FakeResponse(400, {"code": "42501", "message": "permission denied for table organization_members"})
                return _FakeResponse(403, {"code": "42501", "message": "new row violates row-level security policy"})
            return _FakeResponse(404, {})

        def delete(self, _url: str, headers: dict[str, str] | None = None, **_kw: object) -> _FakeResponse:
            _ = headers
            return _FakeResponse(200, [])

        def post(self, url: str, headers: dict[str, str], json: dict[str, object]) -> _FakeResponse:
            assert url.endswith("/rest/v1/rpc/set_org_member_role")
            assert headers["Authorization"] == "Bearer test-owner-token"
            new_role = str(json["new_role"])
            rpc_history.append(new_role)
            member_roles[str(json["target_user_id"])] = new_role
            if fail_after_promotion and new_role == "admin":
                state["inject_post_promotion_mismatch"] = True
            return _FakeResponse(200, {"role": new_role})

    def _forbid_socket(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("Real network socket connections are forbidden in mocked tests")

    monkeypatch.setattr(socket, "create_connection", _forbid_socket)
    monkeypatch.setattr(httpx, "Client", _FakeHTTPClient)
    return member_roles, rpc_history, member_uid


def test_live_rls_role_matrix_runs_full_mocked_flow_on_approved_project(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exercise full role-matrix & restoration flow offline with mocked HTTP on an approved synthetic ref."""
    member_roles, rpc_history, member_uid = _install_mock_supabase_env(monkeypatch)
    test_live_rls_role_matrix_and_column_restrictions()
    assert rpc_history == ["admin", "member"]
    assert member_roles[member_uid] == "member"


def test_live_rls_role_matrix_restores_member_role_after_post_promotion_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Force an assertion failure right after promotion and verify finally restores 'member'."""
    member_roles, rpc_history, member_uid = _install_mock_supabase_env(
        monkeypatch, fail_after_promotion=True
    )

    with pytest.raises(AssertionError, match="unexpected_role"):
        test_live_rls_role_matrix_and_column_restrictions()

    assert rpc_history == ["admin", "member"]
    assert member_roles[member_uid] == "member"
