"""Security and behavioral regression tests for Organization Invitations and Team Management."""

from __future__ import annotations

import hashlib
import json
import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from postgrest.exceptions import APIError

from backend.app.api.deps import get_groq_analyzer, get_memory_adapter, get_repository
from backend.app.core.config import Settings
from backend.app.core.errors import AppError
from backend.app.core.logging import get_audit_logger
from backend.app.core.security import AuthenticatedUser, get_current_user
from backend.app.main import create_app
from backend.app.repositories.memory_repo import InMemoryIncidentRepository
from backend.app.repositories.supabase_repo import SupabaseIncidentRepository
from backend.app.services.groq_service import GroqIncidentAnalyzer
from backend.app.services.memory_adapter import MockMemoryAdapter
from backend.tests.conftest import FakeGroqSDKClient


def _make_client_for_user(
    repo: InMemoryIncidentRepository,
    user: AuthenticatedUser,
    memory_adapter: MockMemoryAdapter | None = None,
) -> TestClient:
    app = create_app()
    settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        APP_ENV="development",
        GROQ_API_KEY="dummy-groq-test-key",
        GROQ_MODEL="openai/gpt-oss-120b",
        GROQ_FALLBACK_MODEL="qwen/qwen3.8-27b",
        MEMORY_ADAPTER_MODE="mock",
        STORAGE_BACKEND_MODE="memory",
    )
    app.dependency_overrides[get_current_user] = lambda: user
    app.dependency_overrides[get_repository] = lambda: repo
    app.dependency_overrides[get_memory_adapter] = lambda: (memory_adapter or MockMemoryAdapter())
    app.dependency_overrides[get_groq_analyzer] = lambda: GroqIncidentAnalyzer(
        settings=settings,
        client=FakeGroqSDKClient(),  # type: ignore[arg-type]
    )
    return TestClient(app)


def _setup_two_orgs():
    repo = InMemoryIncidentRepository()
    org_a = UUID("10000000-0000-4000-8000-00000000000a")
    org_b = UUID("20000000-0000-4000-8000-00000000000b")
    owner_a = AuthenticatedUser(user_id=UUID("aaaa0001-0000-4000-8000-000000000001"), email="owner-a@acme.io")
    admin_a = AuthenticatedUser(user_id=UUID("aaaa0002-0000-4000-8000-000000000002"), email="admin-a@acme.io")
    member_a = AuthenticatedUser(user_id=UUID("aaaa0003-0000-4000-8000-000000000003"), email="member-a@acme.io")
    owner_b = AuthenticatedUser(user_id=UUID("bbbb0001-0000-4000-8000-000000000001"), email="owner-b@rival.io")
    invitee = AuthenticatedUser(user_id=UUID("cccc0001-0000-4000-8000-000000000001"), email="new.eng@acme.io")
    other_user = AuthenticatedUser(user_id=UUID("dddd0001-0000-4000-8000-000000000001"), email="other@elsewhere.io")

    repo.add_membership(owner_a.user_id, org_a, "owner", name="Acme Org A", email=owner_a.email, full_name="Owner A")
    repo.add_membership(admin_a.user_id, org_a, "admin", name="Acme Org A", email=admin_a.email, full_name="Admin A")
    repo.add_membership(member_a.user_id, org_a, "member", name="Acme Org A", email=member_a.email, full_name="Member A")
    repo.add_membership(owner_b.user_id, org_b, "owner", name="Rival Org B", email=owner_b.email, full_name="Owner B")
    repo.register_user_profile(invitee.user_id, email=invitee.email or "", full_name="New Engineer")
    repo.register_user_profile(other_user.user_id, email=other_user.email or "", full_name="Other User")
    return repo, org_a, org_b, owner_a, admin_a, member_a, owner_b, invitee, other_user


def test_owner_can_invite_and_invited_user_joins_existing_org_without_new_org() -> None:
    repo, org_a, _org_b, owner_a, _admin_a, member_a, _owner_b, invitee, _other = _setup_two_orgs()
    owner_client = _make_client_for_user(repo, owner_a)
    invitee_client = _make_client_for_user(repo, invitee)

    # Track audit logs to confirm plaintext token and hash are never logged.
    audit_records: list[str] = []

    class _Capture(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            audit_records.append(record.getMessage())

    handler = _Capture()
    audit_logger = get_audit_logger()
    audit_logger.addHandler(handler)
    try:
        res = owner_client.post(
            f"/api/v1/organizations/{org_a}/invitations",
            json={"email": "NEW.ENG@acme.io", "role": "member", "expires_in_hours": 48},
        )
        assert res.status_code == 201, res.text
        created = res.json()
        raw_token = created["invite_token"]
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        assert created["invitation"]["email"] == "new.eng@acme.io"
        assert created["invitation"]["role"] == "member"
        assert created["invite_path"] == f"/invite/{raw_token}"
        assert created["email_delivery_configured"] is False
        assert "token_hash" not in created["invitation"]
        assert "token_hash" not in json.dumps(created)

        # Only SHA-256 hash stored in repo, never plaintext token.
        stored_invite = repo._invitations_by_id[UUID(created["invitation"]["invitation_id"])]
        assert stored_invite["token_hash"] == token_hash
        assert raw_token not in json.dumps(stored_invite, default=str)

        # Duplicate active invitation for same email is blocked.
        dup = owner_client.post(
            f"/api/v1/organizations/{org_a}/invitations",
            json={"email": "new.eng@acme.io", "role": "member"},
        )
        assert dup.status_code == 409
        assert dup.json()["error"]["code"] == "DUPLICATE_INVITATION"

        # Listing pending invitations never exposes token_hash or raw token.
        listed = owner_client.get(f"/api/v1/organizations/{org_a}/invitations")
        assert listed.status_code == 200
        assert listed.json()["total"] == 1
        assert token_hash not in listed.text
        assert raw_token not in listed.text

        # Accept invitation as invitee -> joins existing Org A without creating any new organization.
        org_count_before = len(repo._org_metadata)
        accepted = invitee_client.post("/api/v1/invitations/accept", json={"token": raw_token})
        assert accepted.status_code == 200, accepted.text
        acc_body = accepted.json()
        assert acc_body["organization_id"] == str(org_a)
        assert acc_body["role"] == "member"
        assert acc_body["replayed"] is False
        assert acc_body["hindsight_bank_id"] == f"sentinel-org-{org_a}"
        assert len(repo._org_metadata) == org_count_before

        # /api/v1/me for invitee shows ONLY Org A (no newly spawned personal org).
        me_res = invitee_client.get("/api/v1/me")
        assert me_res.status_code == 200
        me = me_res.json()
        assert me["membership_status"] == "resolved"
        assert [o["organization_id"] for o in me["organizations"]] == [str(org_a)]

        # Existing members retain access.
        member_client = _make_client_for_user(repo, member_a)
        roster_as_member = member_client.get(f"/api/v1/organizations/{org_a}/members")
        assert roster_as_member.status_code == 200
        assert roster_as_member.json()["total"] == 4
        # Ordinary members do not receive teammate email addresses.
        assert all(m["email"] is None for m in roster_as_member.json()["items"])

        # Owners do receive emails in the roster.
        roster_as_owner = owner_client.get(f"/api/v1/organizations/{org_a}/members")
        assert roster_as_owner.status_code == 200
        assert any(m["email"] == "new.eng@acme.io" for m in roster_as_owner.json()["items"])

        # Idempotent replay by the SAME invitee returns 200 replayed=True.
        replay = invitee_client.post("/api/v1/invitations/accept", json={"token": raw_token})
        assert replay.status_code == 200
        assert replay.json()["replayed"] is True
        assert replay.json()["organization_id"] == str(org_a)

        # Ensure audit logs never leaked raw_token or token_hash.
        joined_logs = "\n".join(audit_records)
        assert raw_token not in joined_logs
        assert token_hash not in joined_logs
    finally:
        audit_logger.removeHandler(handler)


def test_unauthorized_member_cannot_invite_or_view_invitations_and_admin_cannot_invite_admin() -> None:
    repo, org_a, _org_b, _owner_a, admin_a, member_a, _owner_b, _invitee, _other = _setup_two_orgs()
    member_client = _make_client_for_user(repo, member_a)
    admin_client = _make_client_for_user(repo, admin_a)

    assert member_client.post(
        f"/api/v1/organizations/{org_a}/invitations",
        json={"email": "x@acme.io", "role": "member"},
    ).status_code == 403
    assert member_client.get(f"/api/v1/organizations/{org_a}/invitations").status_code == 403

    # Admin may invite member, but NOT admin or owner (prevents role escalation).
    admin_invite_member = admin_client.post(
        f"/api/v1/organizations/{org_a}/invitations",
        json={"email": "m1@acme.io", "role": "member"},
    )
    assert admin_invite_member.status_code == 201
    admin_invite_admin = admin_client.post(
        f"/api/v1/organizations/{org_a}/invitations",
        json={"email": "a1@acme.io", "role": "admin"},
    )
    assert admin_invite_admin.status_code == 403
    admin_invite_owner = admin_client.post(
        f"/api/v1/organizations/{org_a}/invitations",
        json={"email": "o1@acme.io", "role": "owner"},
    )
    assert admin_invite_owner.status_code == 422


def test_wrong_email_unverified_email_expired_reused_and_revoked_invitations_rejected() -> None:
    repo, org_a, _org_b, owner_a, _admin_a, _member_a, _owner_b, invitee, other = _setup_two_orgs()
    owner_client = _make_client_for_user(repo, owner_a)
    invitee_client = _make_client_for_user(repo, invitee)
    other_client = _make_client_for_user(repo, other)

    # 1. Wrong email rejected without granting access.
    created = owner_client.post(
        f"/api/v1/organizations/{org_a}/invitations",
        json={"email": invitee.email, "role": "member"},
    ).json()
    raw_token = created["invite_token"]
    wrong_res = other_client.post("/api/v1/invitations/accept", json={"token": raw_token})
    assert wrong_res.status_code == 403
    assert wrong_res.json()["error"]["code"] == "INVITATION_EMAIL_MISMATCH"
    assert not repo.is_org_member(other.user_id, org_a)

    # 2. Unverified email rejected.
    unverified_invitee = AuthenticatedUser(
        user_id=invitee.user_id,
        email=invitee.email,
        email_verified=False,
    )
    unverified_client = _make_client_for_user(repo, unverified_invitee)
    unver_res = unverified_client.post("/api/v1/invitations/accept", json={"token": raw_token})
    assert unver_res.status_code == 403
    assert unver_res.json()["error"]["code"] == "EMAIL_NOT_VERIFIED"

    # 3. Valid accept followed by token reuse by a different user (even same email spoofed via different UID).
    assert invitee_client.post("/api/v1/invitations/accept", json={"token": raw_token}).status_code == 200
    reused_by_other_uid = AuthenticatedUser(user_id=uuid4(), email=invitee.email)
    reuse_res = _make_client_for_user(repo, reused_by_other_uid).post(
        "/api/v1/invitations/accept",
        json={"token": raw_token},
    )
    assert reuse_res.status_code == 409
    assert reuse_res.json()["error"]["code"] == "INVITATION_ALREADY_USED"

    # 4. Revoked invitation rejected.
    rev_created = owner_client.post(
        f"/api/v1/organizations/{org_a}/invitations",
        json={"email": "revoked@acme.io", "role": "member"},
    ).json()
    rev_token = rev_created["invite_token"]
    rev_id = rev_created["invitation"]["invitation_id"]
    rev_res = owner_client.delete(f"/api/v1/organizations/{org_a}/invitations/{rev_id}")
    assert rev_res.status_code == 200
    assert rev_res.json()["status"] == "revoked"
    revoked_user = AuthenticatedUser(user_id=uuid4(), email="revoked@acme.io")
    accept_rev = _make_client_for_user(repo, revoked_user).post(
        "/api/v1/invitations/accept",
        json={"token": rev_token},
    )
    assert accept_rev.status_code == 403
    assert accept_rev.json()["error"]["code"] == "INVITATION_REVOKED"

    # 5. Expired invitation rejected.
    exp_created = owner_client.post(
        f"/api/v1/organizations/{org_a}/invitations",
        json={"email": "expired@acme.io", "role": "member"},
    ).json()
    exp_token = exp_created["invite_token"]
    exp_id = UUID(exp_created["invitation"]["invitation_id"])
    repo._invitations_by_id[exp_id]["expires_at"] = datetime.now(timezone.utc) - timedelta(seconds=5)
    expired_user = AuthenticatedUser(user_id=uuid4(), email="expired@acme.io")
    accept_exp = _make_client_for_user(repo, expired_user).post(
        "/api/v1/invitations/accept",
        json={"token": exp_token},
    )
    assert accept_exp.status_code == 410
    assert accept_exp.json()["error"]["code"] == "INVITATION_EXPIRED"


def test_cross_org_invitation_abuse_and_incident_memory_isolation() -> None:
    memory_adapter = MockMemoryAdapter()
    repo, org_a, org_b, owner_a, _admin_a, _member_a, owner_b, invitee, _other = _setup_two_orgs()
    client_a = _make_client_for_user(repo, owner_a, memory_adapter)
    client_b = _make_client_for_user(repo, owner_b, memory_adapter)

    # Org B owner cannot invite into, list, revoke, or view members of Org A.
    inv_a = client_a.post(
        f"/api/v1/organizations/{org_a}/invitations",
        json={"email": invitee.email, "role": "member"},
    ).json()
    inv_a_id = inv_a["invitation"]["invitation_id"]
    assert client_b.post(
        f"/api/v1/organizations/{org_a}/invitations",
        json={"email": "intruder@rival.io", "role": "member"},
    ).status_code == 403
    assert client_b.get(f"/api/v1/organizations/{org_a}/invitations").status_code == 403
    assert client_b.delete(f"/api/v1/organizations/{org_b}/invitations/{inv_a_id}").status_code == 404
    assert client_b.delete(f"/api/v1/organizations/{org_a}/invitations/{inv_a_id}").status_code == 403
    assert client_b.get(f"/api/v1/organizations/{org_a}/members").status_code == 403

    # Create incident + analyze in Org B; Org A cannot read Org B incidents or memories.
    inc_b = client_b.post(
        "/api/v1/incidents",
        json={
            "organization_id": str(org_b),
            "title": "Org B database timeout",
            "service_name": "rival-billing",
            "environment": "production",
            "description": "Isolated tenant incident that Org A must never see.",
            "error_logs": "ERROR Connection timed out on rival-billing",
            "reported_severity": "high",
        },
    )
    assert inc_b.status_code == 201
    inc_b_id = inc_b.json()["incident_id"]

    assert client_a.get(f"/api/v1/incidents/{inc_b_id}").status_code == 404
    assert client_a.get(f"/api/v1/incidents/{inc_b_id}/memories").status_code == 404
    assert client_a.get(f"/api/v1/incidents?organization_id={org_b}").status_code == 403
    assert client_a.get(f"/api/v1/metrics?organization_id={org_b}").status_code == 403

    # Invitee joining Org A gains access ONLY to Org A, never Org B.
    invitee_client = _make_client_for_user(repo, invitee, memory_adapter)
    assert invitee_client.post(
        "/api/v1/invitations/accept",
        json={"token": inv_a["invite_token"]},
    ).status_code == 200
    assert invitee_client.get(f"/api/v1/incidents/{inc_b_id}").status_code == 404
    assert invitee_client.get(f"/api/v1/incidents/{inc_b_id}/memories").status_code == 404


def test_role_escalation_and_last_owner_protection() -> None:
    repo, org_a, _org_b, owner_a, admin_a, member_a, _owner_b, _invitee, _other = _setup_two_orgs()
    owner_client = _make_client_for_user(repo, owner_a)
    admin_client = _make_client_for_user(repo, admin_a)
    member_client = _make_client_for_user(repo, member_a)

    # Member cannot promote self.
    assert member_client.patch(
        f"/api/v1/organizations/{org_a}/members/{member_a.user_id}/role",
        json={"role": "admin"},
    ).status_code == 403

    # Admin cannot promote anyone or remove another admin or owner.
    assert admin_client.patch(
        f"/api/v1/organizations/{org_a}/members/{member_a.user_id}/role",
        json={"role": "admin"},
    ).status_code == 403
    assert admin_client.delete(
        f"/api/v1/organizations/{org_a}/members/{admin_a.user_id}",
    ).status_code == 403
    assert admin_client.delete(
        f"/api/v1/organizations/{org_a}/members/{owner_a.user_id}",
    ).status_code == 403

    # Owner cannot demote or remove the last/only owner.
    demote_owner = owner_client.patch(
        f"/api/v1/organizations/{org_a}/members/{owner_a.user_id}/role",
        json={"role": "admin"},
    )
    assert demote_owner.status_code == 409
    assert demote_owner.json()["error"]["code"] == "LAST_OWNER_PROTECTED"

    remove_owner = owner_client.delete(
        f"/api/v1/organizations/{org_a}/members/{owner_a.user_id}",
    )
    assert remove_owner.status_code == 409
    assert remove_owner.json()["error"]["code"] == "LAST_OWNER_PROTECTED"

    # Owner cannot set invalid role 'owner' via PATCH.
    assert owner_client.patch(
        f"/api/v1/organizations/{org_a}/members/{member_a.user_id}/role",
        json={"role": "owner"},
    ).status_code == 422

    # Owner can promote member -> admin, demote back -> member, and remove member.
    promote = owner_client.patch(
        f"/api/v1/organizations/{org_a}/members/{member_a.user_id}/role",
        json={"role": "admin"},
    )
    assert promote.status_code == 200
    assert promote.json()["role"] == "admin"

    demote = owner_client.patch(
        f"/api/v1/organizations/{org_a}/members/{member_a.user_id}/role",
        json={"role": "member"},
    )
    assert demote.status_code == 200
    assert demote.json()["role"] == "member"

    removed = owner_client.delete(f"/api/v1/organizations/{org_a}/members/{member_a.user_id}")
    assert removed.status_code == 200
    assert removed.json()["removed"] is True
    assert not repo.is_org_member(member_a.user_id, org_a)


def test_supabase_repo_maps_0006_rpc_errors_and_migration_missing() -> None:
    class _ErrClient:
        def __init__(self, exc: Exception) -> None:
            self._exc = exc

        def rpc(self, _name: str, _params: dict):
            return self

        def execute(self):
            raise self._exc

    settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        SUPABASE_URL="https://proj.supabase.co",
        SUPABASE_SERVICE_ROLE_KEY="dummy-svc-key",
    )
    org_id = uuid4()
    uid = uuid4()

    missing_fn_repo = SupabaseIncidentRepository(
        settings=settings,
        client=_ErrClient(APIError({"code": "PGRST202", "message": "Could not find the function"})),
    )
    with pytest.raises(AppError) as missing_exc:
        missing_fn_repo.accept_organization_invitation(
            token_hash="a" * 64,
            user_id=uid,
            user_email="a@example.com",
        )
    assert missing_exc.value.status_code == 503
    assert missing_exc.value.code == "DATABASE_MIGRATION_REQUIRED"

    last_owner_repo = SupabaseIncidentRepository(
        settings=settings,
        client=_ErrClient(APIError({"code": "23505", "message": "LAST_OWNER_PROTECTED: cannot remove owner"})),
    )
    with pytest.raises(AppError) as owner_exc:
        last_owner_repo.remove_org_member(
            actor_user_id=uid,
            organization_id=org_id,
            target_user_id=uid,
        )
    assert owner_exc.value.status_code == 409
    assert owner_exc.value.code == "LAST_OWNER_PROTECTED"


def test_migration_0006_and_rls_policy_static_security_invariants() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    mig_sql = (repo_root / "database" / "migrations" / "0006_organization_invitations.sql").read_text(encoding="utf-8")
    pol_sql = (repo_root / "database" / "policies" / "0006_organization_invitations_rls.sql").read_text(encoding="utf-8")

    # Token hash uniqueness & strict check constraints.
    assert "token_hash text not null unique" in mig_sql
    assert "role in ('admin', 'member')" in mig_sql
    assert "uq_org_invitations_active_email" in mig_sql
    assert "where (status = 'pending')" in mig_sql

    # Every 0006 RPC is locked down to service_role only.
    for fn_name in (
        "create_organization_invitation_atomic",
        "accept_organization_invitation_atomic",
        "update_org_member_role_atomic",
        "remove_org_member_atomic",
    ):
        assert f"revoke all on function public.{fn_name}" in mig_sql
        assert f"from public, anon, authenticated;" in mig_sql
        assert f"grant execute on function public.{fn_name}" in mig_sql

    # handle_new_user skips org creation for valid invite token + matching email.
    assert "invite_token_raw" in mig_sql
    assert "new.email_confirmed_at is not null" in mig_sql

    # RLS excludes token_hash from authenticated SELECT grant and blocks anon/member.
    assert "enable row level security" in pol_sql
    assert "revoke all on table public.organization_invitations from public, anon, authenticated;" in pol_sql
    select_grant_block = pol_sql.split("grant select (", 1)[1].split(") on table", 1)[0]
    assert "token_hash" not in select_grant_block
    assert "public.is_org_admin(organization_id)" in pol_sql


def test_c01_h02_h03_sql_static_plpgsql_and_security_validation() -> None:
    """Validate PL/pgSQL structure and security invariants in 0006 without requiring live PG."""
    import re

    repo_root = Path(__file__).resolve().parents[2]
    mig_sql = (repo_root / "database" / "migrations" / "0006_organization_invitations.sql").read_text(encoding="utf-8")

    # C-01: Zero `FOR UPDATE` inside `EXISTS (...)` subqueries anywhere in 0006.
    assert re.search(r"select\s+exists\s*\([^;]*for\s+update", mig_sql, flags=re.IGNORECASE) is None
    assert mig_sql.lower().count("perform 1") >= 5

    # Extract every dollar-quoted PL/pgSQL body and check balanced begin/end, if/end if.
    bodies = re.findall(r"as\s+\$\$(.*?)\$\$;", mig_sql, flags=re.IGNORECASE | re.DOTALL)
    assert len(bodies) == 7  # 6 RPCs + handle_new_user
    for idx, body in enumerate(bodies):
        no_comments = re.sub(r"--[^\n]*", "", body)
        no_strings = re.sub(r"'([^']|'')*'", "''", no_comments)
        if_count = len(re.findall(r"(?<!end\s)\bif\b", no_strings, flags=re.IGNORECASE))
        end_if_count = len(re.findall(r"\bend\s+if\s*;", no_strings, flags=re.IGNORECASE))
        assert if_count == end_if_count, f"Unbalanced IF/END IF in body #{idx}: {if_count} vs {end_if_count}"
        begin_count = len(re.findall(r"\bbegin\b", no_strings, flags=re.IGNORECASE))
        end_count = len(re.findall(r"\bend\s*;", no_strings, flags=re.IGNORECASE))
        assert begin_count == end_count, f"Unbalanced BEGIN/END in body #{idx}: {begin_count} vs {end_count}"

    # Every new RPC is locked down strictly to service_role only with pinned search_path.
    for fn_name in (
        "create_organization_invitation_atomic",
        "accept_organization_invitation_atomic",
        "revoke_organization_invitation_atomic",
        "provision_personal_workspace_atomic",
        "update_org_member_role_atomic",
        "remove_org_member_atomic",
    ):
        assert f"create or replace function public.{fn_name}" in mig_sql
        assert f"revoke all on function public.{fn_name}" in mig_sql
        assert f"grant execute on function public.{fn_name}" in mig_sql

    # H-02: handle_new_user strips plaintext invite_token from auth.users.raw_user_meta_data.
    assert "raw_user_meta_data ? 'invite_token'" in mig_sql
    assert "raw_user_meta_data = coalesce(raw_user_meta_data, '{}'::jsonb) - 'invite_token'" in mig_sql

    # H-03: revoke_organization_invitation_atomic locks org, member, invitation and checks expiry.
    assert "v_invite.expires_at <= v_now" in mig_sql
    assert "INVITATION_EXPIRED" in mig_sql

    # L-01: pgcrypto digest note and search_path documented cleanly.
    assert "set search_path = public, auth, extensions, pg_temp" in mig_sql
    assert "p.proname = 'digest'" in mig_sql


def test_h02_personal_workspace_recovery_and_h03_revoke_edge_cases() -> None:
    repo, org_a, _org_b, owner_a, admin_a, _member_a, _owner_b, invitee, _other = _setup_two_orgs()
    owner_client = _make_client_for_user(repo, owner_a)
    admin_client = _make_client_for_user(repo, admin_a)
    invitee_client = _make_client_for_user(repo, invitee)

    # Admin cannot revoke an admin-role invitation created by Owner (403).
    adm_inv = owner_client.post(
        f"/api/v1/organizations/{org_a}/invitations",
        json={"email": "newadmin@acme.io", "role": "admin"},
    ).json()
    adm_inv_id = adm_inv["invitation"]["invitation_id"]
    assert admin_client.delete(
        f"/api/v1/organizations/{org_a}/invitations/{adm_inv_id}",
    ).status_code == 403

    # Revoking an already-expired invitation returns 410 INVITATION_EXPIRED (not 200 revoked).
    exp_inv = owner_client.post(
        f"/api/v1/organizations/{org_a}/invitations",
        json={"email": "late@acme.io", "role": "member"},
    ).json()
    exp_inv_id = UUID(exp_inv["invitation"]["invitation_id"])
    repo._invitations_by_id[exp_inv_id]["expires_at"] = datetime.now(timezone.utc) - timedelta(seconds=10)
    rev_exp = owner_client.delete(f"/api/v1/organizations/{org_a}/invitations/{exp_inv_id}")
    assert rev_exp.status_code == 410
    assert rev_exp.json()["error"]["code"] == "INVITATION_EXPIRED"

    # Unverified user cannot use personal workspace recovery.
    unverified_user = AuthenticatedUser(user_id=uuid4(), email="stranded@acme.io", email_verified=False)
    assert _make_client_for_user(repo, unverified_user).post("/api/v1/organizations/personal").status_code == 403

    # Verified zero-org user CAN recover with a personal workspace.
    create_rec = invitee_client.post("/api/v1/organizations/personal", json={"name": "Recovery Space"})
    assert create_rec.status_code == 201, create_rec.text
    rec_body = create_rec.json()
    assert rec_body["role"] == "owner"
    assert rec_body["name"] == "Recovery Space"
    assert rec_body["is_demo"] is False

    # Existing org member CANNOT create duplicate workspace via recovery endpoint (409).
    dup_rec = invitee_client.post("/api/v1/organizations/personal", json={"name": "Second Space"})
    assert dup_rec.status_code == 409
    assert dup_rec.json()["error"]["code"] == "ALREADY_HAS_ORGANIZATION"


def test_m03_role_update_response_contract_and_email_verified_auth_verifier(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import httpx
    from backend.app.core.security import SupabaseAuthVerifier
    from backend.app.schemas.organizations import UpdateMemberRoleResponse

    repo, org_a, _org_b, owner_a, _admin_a, member_a, _owner_b, _invitee, _other = _setup_two_orgs()
    owner_client = _make_client_for_user(repo, owner_a)
    resp = owner_client.patch(
        f"/api/v1/organizations/{org_a}/members/{member_a.user_id}/role",
        json={"role": "admin"},
    )
    assert resp.status_code == 200
    parsed = UpdateMemberRoleResponse.model_validate(resp.json())
    assert parsed.organization_id == org_a
    assert parsed.user_id == member_a.user_id
    assert parsed.role == "admin"

    # Verify SupabaseAuthVerifier maps email_confirmed_at accurately.
    uid = uuid4()

    def _make_fake_http(payload: dict):
        class _Resp:
            status_code = 200

            def json(self):
                return payload

        class _Client:
            def __init__(self, **_kwargs):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def get(self, *_args, **_kwargs):
                return _Resp()

        return _Client

    settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        SUPABASE_URL="https://proj.supabase.co",
        SUPABASE_ANON_KEY="dummy-anon-key",
    )
    verifier = SupabaseAuthVerifier(settings=settings)
    monkeypatch.setattr(httpx, "Client", _make_fake_http({"id": str(uid), "email": "u@acme.io", "email_confirmed_at": None}))
    assert verifier.verify_token("header.payload.signature").email_verified is False
    monkeypatch.setattr(httpx, "Client", _make_fake_http({"id": str(uid), "email": "u@acme.io", "email_confirmed_at": "2026-12-21T10:00:00Z"}))
    assert verifier.verify_token("header.payload.signature").email_verified is True


def test_supabase_repo_all_invitation_rpc_and_roster_paths() -> None:
    org_id = uuid4()
    actor_id = uuid4()
    member_id = uuid4()
    inv_id = uuid4()
    now_iso = "2026-12-21T12:00:00+00:00"
    exp_iso = "2026-12-24T12:00:00+00:00"
    rpc_calls: list[tuple[str, dict]] = []

    class _FakeSupabaseClient:
        def __init__(self, *, embed_error: bool = False) -> None:
            self._embed_error = embed_error

        def rpc(self, name: str, params: dict):
            rpc_calls.append((name, params))

            class _RpcExec:
                def execute(self_inner):
                    if name == "revoke_organization_invitation_atomic":
                        return type("R", (), {"data": {"id": str(inv_id), "organization_id": str(org_id), "email": "x@acme.io", "role": "member", "status": "revoked", "expires_at": exp_iso, "created_at": now_iso}})()
                    if name == "create_organization_invitation_atomic":
                        return type("R", (), {"data": {"id": str(inv_id), "organization_id": str(org_id), "email": "x@acme.io", "role": "member", "status": "pending", "expires_at": exp_iso, "created_at": now_iso}})()
                    if name == "update_org_member_role_atomic":
                        return type("R", (), {"data": {"organization_id": str(org_id), "user_id": str(member_id), "role": "admin", "created_at": now_iso}})()
                    if name == "provision_personal_workspace_atomic":
                        return type("R", (), {"data": {"organization_id": str(org_id), "name": "My Space", "role": "owner", "is_demo": False, "hindsight_bank_id": f"sentinel-org-{org_id}"}})()
                    raise AssertionError(f"Unexpected RPC {name}")

            return _RpcExec()

        def table(self, name: str):
            parent = self

            class _Q:
                def __init__(self) -> None:
                    self._cols = ""

                def select(self, cols: str):
                    self._cols = cols
                    return self

                def eq(self, *_args):
                    return self

                def gt(self, *_args):
                    return self

                def order(self, *_args, **_kwargs):
                    return self

                def limit(self, *_args):
                    return self

                def execute(self_inner):
                    if name == "organization_members" and self_inner._cols == "role":
                        return type("R", (), {"data": [{"role": "owner"}]})()
                    if name == "organization_invitations":
                        return type("R", (), {"data": [{"id": str(inv_id), "organization_id": str(org_id), "email": "x@acme.io", "role": "member", "status": "pending", "expires_at": exp_iso, "created_at": now_iso}]})()
                    if name == "organizations":
                        return type("R", (), {"data": [{"id": str(org_id), "name": "Acme"}]})()
                    if name == "organization_members" and "profiles(" in self_inner._cols:
                        if parent._embed_error:
                            raise APIError({"code": "PGRST200", "message": "Could not find relationship"})
                        return type("R", (), {"data": [{"user_id": str(member_id), "role": "member", "created_at": now_iso, "profiles": {"email": "m@acme.io", "full_name": "Mem", "avatar_url": None}}]})()
                    if name == "organization_members":
                        return type("R", (), {"data": [{"user_id": str(member_id), "role": "member", "created_at": now_iso}]})()
                    raise AssertionError(f"Unexpected query {name} cols={self_inner._cols}")

            return _Q()

    settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        SUPABASE_URL="https://proj.supabase.co",
        SUPABASE_SERVICE_ROLE_KEY="dummy-svc-key",
    )
    repo = SupabaseIncidentRepository(settings=settings, client=_FakeSupabaseClient())
    created = repo.create_organization_invitation(
        actor_user_id=actor_id,
        organization_id=org_id,
        email="x@acme.io",
        role="member",
        token_hash="b" * 64,
    )
    assert created.status == "pending"
    assert len(repo.list_organization_invitations(actor_user_id=actor_id, organization_id=org_id)) == 1
    revoked = repo.revoke_organization_invitation(
        actor_user_id=actor_id,
        organization_id=org_id,
        invitation_id=inv_id,
    )
    assert revoked.status == "revoked"
    updated = repo.update_org_member_role(
        actor_user_id=actor_id,
        organization_id=org_id,
        target_user_id=member_id,
        new_role="admin",
    )
    assert updated["role"] == "admin"
    ws = repo.create_personal_workspace(user_id=actor_id, user_email="a@acme.io", workspace_name="My Space")
    assert ws["organization_id"] == org_id

    # Verify atomic RPC names (revoke never uses multi-step REST update!).
    assert [c[0] for c in rpc_calls] == [
        "create_organization_invitation_atomic",
        "revoke_organization_invitation_atomic",
        "update_org_member_role_atomic",
        "provision_personal_workspace_atomic",
    ]

    # Verify include_email filtering and PGRST200 fallback.
    _org_name, roster_with_email = repo.list_organization_members(
        actor_user_id=actor_id,
        organization_id=org_id,
        include_email=True,
    )
    assert roster_with_email[0].email == "m@acme.io"
    _org_name, roster_no_email = repo.list_organization_members(
        actor_user_id=actor_id,
        organization_id=org_id,
        include_email=False,
    )
    assert roster_no_email[0].email is None

    fallback_repo = SupabaseIncidentRepository(settings=settings, client=_FakeSupabaseClient(embed_error=True))
    _org_name, fallback_roster = fallback_repo.list_organization_members(
        actor_user_id=actor_id,
        organization_id=org_id,
        include_email=True,
    )
    assert fallback_roster[0].user_id == member_id
    assert fallback_roster[0].email is None


def test_m01_m02_accept_rpc_lock_ordering_and_profile_row_lock() -> None:
    """Verify forward-only migration 0007 fixes M-01/M-02 cleanly while preserving 0006 untouched."""
    import re

    repo_root = Path(__file__).resolve().parents[2]
    migrations_dir = repo_root / "database" / "migrations"
    migration_names = sorted(p.name for p in migrations_dir.glob("*.sql"))
    assert "0006_organization_invitations.sql" in migration_names
    assert "0007_harden_invitation_acceptance_concurrency.sql" in migration_names
    assert migration_names.index("0006_organization_invitations.sql") < migration_names.index(
        "0007_harden_invitation_acceptance_concurrency.sql"
    )
    assert migration_names[-1] == "0007_harden_invitation_acceptance_concurrency.sql"

    mig_0006 = (migrations_dir / "0006_organization_invitations.sql").read_text(encoding="utf-8")
    mig_0007 = (migrations_dir / "0007_harden_invitation_acceptance_concurrency.sql").read_text(
        encoding="utf-8"
    )

    # Confirm 0006 remains the unmodified baseline definition (no M-01/M-02 backport into applied 0006).
    assert "M-01:" not in mig_0006
    assert "M-02:" not in mig_0006

    # Verify 0007 exact function signature, return type, SECURITY DEFINER, search_path, and grants.
    assert re.search(
        r"create\s+or\s+replace\s+function\s+public\.accept_organization_invitation_atomic\s*\(\s*"
        r"p_token_hash\s+text\s*,\s*p_user_id\s+uuid\s*,\s*p_user_email\s+text\s*\)\s*"
        r"returns\s+jsonb\s+language\s+plpgsql\s+security\s+definer\s+"
        r"set\s+search_path\s*=\s*public\s*,\s*pg_temp",
        mig_0007,
        flags=re.IGNORECASE,
    ) is not None
    assert (
        "revoke all on function public.accept_organization_invitation_atomic(text, uuid, text) "
        "from public, anon, authenticated;"
    ) in mig_0007
    assert (
        "grant execute on function public.accept_organization_invitation_atomic(text, uuid, text) "
        "to service_role;"
    ) in mig_0007

    # Static PL/pgSQL syntax check on 0007 (balanced IF/END IF, BEGIN/END, no FOR UPDATE in EXISTS).
    assert re.search(r"select\s+exists\s*\([^;]*for\s+update", mig_0007, flags=re.IGNORECASE) is None
    bodies = re.findall(r"as\s+\$\$(.*?)\$\$;", mig_0007, flags=re.IGNORECASE | re.DOTALL)
    assert len(bodies) == 1
    no_comments = re.sub(r"--[^\n]*", "", bodies[0])
    no_strings = re.sub(r"'([^']|'')*'", "''", no_comments)
    assert len(re.findall(r"(?<!end\s)\bif\b", no_strings, flags=re.IGNORECASE)) == len(
        re.findall(r"\bend\s+if\s*;", no_strings, flags=re.IGNORECASE)
    )
    assert len(re.findall(r"\bbegin\b", no_strings, flags=re.IGNORECASE)) == len(
        re.findall(r"\bend\s*;", no_strings, flags=re.IGNORECASE)
    )

    # Confirm 0007 contains only the forward-only replacement of accept_organization_invitation_atomic.
    assert "create table" not in mig_0007.lower()
    assert "alter table" not in mig_0007.lower()
    assert "drop " not in mig_0007.lower()

    # M-01: Unlocked org_id lookup -> lock organizations FOR UPDATE -> lock invitation FOR UPDATE.
    unlocked_lookup = mig_0007.index("select i.organization_id")
    org_lock = mig_0007.index(
        "from public.organizations o\n     where o.id = v_org_id\n       for update;"
    )
    invite_lock = mig_0007.index(
        "from public.organization_invitations i\n     where i.token_hash = p_token_hash\n       and i.organization_id = v_org_id\n       for update;"
    )
    email_check = mig_0007.index("if v_invite.email <> v_email then")
    status_check = mig_0007.index("if v_invite.status = 'accepted' then")
    assert unlocked_lookup < org_lock < invite_lock < email_check < status_check

    # Confirm revoke in 0006 follows the same organizations -> organization_invitations lock order.
    revoke_start = mig_0006.index("create or replace function public.revoke_organization_invitation_atomic")
    revoke_end = mig_0006.index("create or replace function public.provision_personal_workspace_atomic")
    revoke_body = mig_0006[revoke_start:revoke_end]
    revoke_org_lock = revoke_body.index(
        "from public.organizations o\n     where o.id = p_organization_id\n       for update;"
    )
    revoke_invite_lock = revoke_body.index("from public.organization_invitations i")
    assert revoke_org_lock < revoke_invite_lock

    # M-02: profiles row FOR UPDATE sits strictly after profile upsert and before member insert.
    profile_upsert = mig_0007.index("insert into public.profiles (id, email)")
    profile_lock = mig_0007.index(
        "from public.profiles p\n     where p.id = p_user_id\n       for update;"
    )
    member_insert = mig_0007.index("insert into public.organization_members (organization_id, user_id, role)")
    assert profile_upsert < profile_lock < member_insert

    # Verify backend Python caller parameter names match 0007 verbatim.
    repo_src = (repo_root / "backend" / "app" / "repositories" / "supabase_repo.py").read_text(
        encoding="utf-8"
    )
    call_match = re.search(
        r'"accept_organization_invitation_atomic"\s*,\s*\{([^}]+)\}',
        repo_src,
        flags=re.DOTALL,
    )
    assert call_match is not None
    keys = re.findall(r'"(p_[a-z_]+)"\s*:', call_match.group(1))
    assert keys == ["p_token_hash", "p_user_id", "p_user_email"]


def test_m01_m02_concurrent_accept_vs_revoke_and_accept_vs_provision() -> None:
    """Behavioral race checks ensuring single winning outcome for M-01 and M-02 scenarios."""
    import threading

    # M-01 scenario: concurrent accept and revoke on the exact same invitation.
    repo, org_a, _org_b, owner_a, _admin_a, _member_a, _owner_b, invitee, _other = _setup_two_orgs()
    raw_token = "m01-concurrent-token-1234567890abcdef"
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    created = repo.create_organization_invitation(
        actor_user_id=owner_a.user_id,
        organization_id=org_a,
        email=invitee.email or "",
        role="member",
        token_hash=token_hash,
    )
    barrier_1 = threading.Barrier(2)
    results_1: dict[str, tuple[str, int | str]] = {}

    def _do_accept() -> None:
        barrier_1.wait()
        try:
            res = repo.accept_organization_invitation(
                token_hash=token_hash,
                user_id=invitee.user_id,
                user_email=invitee.email or "",
            )
            results_1["accept"] = ("ok", res["status"])
        except AppError as exc:
            results_1["accept"] = ("err", exc.code)

    def _do_revoke() -> None:
        barrier_1.wait()
        try:
            res = repo.revoke_organization_invitation(
                actor_user_id=owner_a.user_id,
                organization_id=org_a,
                invitation_id=created.invitation_id,
            )
            results_1["revoke"] = ("ok", res.status)
        except AppError as exc:
            results_1["revoke"] = ("err", exc.code)

    t1 = threading.Thread(target=_do_accept)
    t2 = threading.Thread(target=_do_revoke)
    t1.start()
    t2.start()
    t1.join(timeout=5)
    t2.join(timeout=5)

    ok_count = sum(1 for status, _ in results_1.values() if status == "ok")
    assert ok_count == 1, f"Expected exactly 1 winner, got {results_1}"
    if results_1["accept"][0] == "ok":
        assert results_1["revoke"] == ("err", "INVITATION_NOT_PENDING")
        assert repo.is_org_member(invitee.user_id, org_a)
    else:
        assert results_1["accept"] == ("err", "INVITATION_REVOKED")
        assert not repo.is_org_member(invitee.user_id, org_a)

    # M-02 scenario: accept vs personal workspace provisioning for a zero-org user.
    repo2, org_a2, _org_b2, owner_a2, _admin_a2, _member_a2, _owner_b2, invitee2, _other2 = _setup_two_orgs()
    raw_token2 = "m02-concurrent-token-1234567890abcdef"
    token_hash2 = hashlib.sha256(raw_token2.encode("utf-8")).hexdigest()
    repo2.create_organization_invitation(
        actor_user_id=owner_a2.user_id,
        organization_id=org_a2,
        email=invitee2.email or "",
        role="member",
        token_hash=token_hash2,
    )
    # First confirm deterministic accept-then-provision refuses creating a second org.
    accepted = repo2.accept_organization_invitation(
        token_hash=token_hash2,
        user_id=invitee2.user_id,
        user_email=invitee2.email or "",
    )
    assert accepted["organization_id"] == org_a2
    with pytest.raises(AppError) as prov_exc:
        repo2.create_personal_workspace(
            user_id=invitee2.user_id,
            user_email=invitee2.email or "",
            workspace_name="Should Not Create",
        )
    assert prov_exc.value.status_code == 409
    assert prov_exc.value.code == "ALREADY_HAS_ORGANIZATION"
    assert repo2.get_user_organization_ids(invitee2.user_id) == [org_a2]

    # Also run a concurrent race between accept and provision on a fresh zero-org invitee.
    repo3, org_a3, _org_b3, owner_a3, _admin_a3, _member_a3, _owner_b3, invitee3, _other3 = _setup_two_orgs()
    raw_token3 = "m02-race-token-1234567890abcdefghij"
    token_hash3 = hashlib.sha256(raw_token3.encode("utf-8")).hexdigest()
    repo3.create_organization_invitation(
        actor_user_id=owner_a3.user_id,
        organization_id=org_a3,
        email=invitee3.email or "",
        role="member",
        token_hash=token_hash3,
    )
    barrier_2 = threading.Barrier(2)
    results_2: dict[str, tuple[str, str]] = {}

    def _race_accept() -> None:
        barrier_2.wait()
        try:
            repo3.accept_organization_invitation(
                token_hash=token_hash3,
                user_id=invitee3.user_id,
                user_email=invitee3.email or "",
            )
            results_2["accept"] = ("ok", "accepted")
        except AppError as exc:
            results_2["accept"] = ("err", exc.code)

    def _race_provision() -> None:
        barrier_2.wait()
        try:
            repo3.create_personal_workspace(
                user_id=invitee3.user_id,
                user_email=invitee3.email or "",
                workspace_name="Race Workspace",
            )
            results_2["provision"] = ("ok", "created")
        except AppError as exc:
            results_2["provision"] = ("err", exc.code)

    t3 = threading.Thread(target=_race_accept)
    t4 = threading.Thread(target=_race_provision)
    t3.start()
    t4.start()
    t3.join(timeout=5)
    t4.join(timeout=5)

    # Either accept won (provision rejected with 409 -> 1 org), or provision committed first
    # (accept still safely joined existing invited org, zero error/deadlock).
    orgs_after = repo3.get_user_organization_ids(invitee3.user_id)
    assert org_a3 in orgs_after
    if results_2["provision"][0] == "err":
        assert results_2["provision"] == ("err", "ALREADY_HAS_ORGANIZATION")
        assert orgs_after == [org_a3]
    else:
        assert results_2["accept"] == ("ok", "accepted")
        assert len(orgs_after) == 2
