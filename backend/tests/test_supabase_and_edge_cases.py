"""Offline unit tests for Supabase auth/repository mocks, duplicate detection, and edge cases."""

from __future__ import annotations

import copy
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from threading import RLock
from typing import Any
from uuid import UUID, uuid4

import httpx
import pytest
from fastapi.testclient import TestClient
from groq import APITimeoutError

from backend.app.core.config import Settings
from backend.app.core.errors import AppError
from backend.app.core.security import SupabaseAuthVerifier
from backend.app.main import create_app
from backend.app.repositories.memory_repo import InMemoryIncidentRepository
from backend.app.repositories.supabase_repo import SupabaseIncidentRepository
from backend.app.schemas.common import Environment, Severity
from backend.app.schemas.incidents import IncidentCreateRequest
from backend.app.services.groq_service import GroqIncidentAnalyzer
from backend.app.services.incident_agent import IncidentAgentService
from backend.app.services.memory_adapter import MockMemoryAdapter
from backend.tests.conftest import FakeGroqSDKClient


@dataclass
class _FakeExecResult:
    data: list[dict[str, Any]]
    count: int | None = None


class _FakeTableQuery:
    def __init__(self, table_name: str, tables: dict[str, list[dict[str, Any]]]) -> None:
        self._table = table_name
        self._tables = tables
        self._filters: list[tuple[str, str, Any]] = []
        self._or_expr: str | None = None
        self._insert_rows: list[dict[str, Any]] | None = None
        self._update_data: dict[str, Any] | None = None
        self._order_col: str | None = None
        self._order_desc = False
        self._limit: int | None = None
        self._range: tuple[int, int] | None = None
        self._want_count = False

    def select(self, *_args: Any, **kwargs: Any) -> "_FakeTableQuery":
        if kwargs.get("count") == "exact":
            self._want_count = True
        return self

    def insert(self, payload: dict[str, Any]) -> "_FakeTableQuery":
        self._insert_rows = [dict(payload)]
        return self

    def update(self, payload: dict[str, Any]) -> "_FakeTableQuery":
        self._update_data = dict(payload)
        return self

    def eq(self, col: str, val: Any) -> "_FakeTableQuery":
        self._filters.append(("eq", col, val))
        return self

    def neq(self, col: str, val: Any) -> "_FakeTableQuery":
        self._filters.append(("neq", col, val))
        return self

    def is_(self, col: str, val: Any) -> "_FakeTableQuery":
        self._filters.append(("is", col, val))
        return self

    def gt(self, col: str, val: Any) -> "_FakeTableQuery":
        self._filters.append(("gt", col, val))
        return self

    def in_(self, col: str, vals: list[Any]) -> "_FakeTableQuery":
        self._filters.append(("in", col, set(vals)))
        return self

    def or_(self, expr: str) -> "_FakeTableQuery":
        self._or_expr = expr
        return self

    def order(self, col: str, desc: bool = False) -> "_FakeTableQuery":
        self._order_col = col
        self._order_desc = desc
        return self

    def limit(self, count: int) -> "_FakeTableQuery":
        self._limit = count
        return self

    def range(self, start: int, end: int) -> "_FakeTableQuery":
        self._range = (start, end)
        return self

    @staticmethod
    def _eval_atom(row: dict[str, Any], expr: str) -> bool:
        col, op, val = expr.split(".", 2)
        if op == "eq":
            return row.get(col) == val
        if op == "is" and val == "null":
            return row.get(col) is None
        return False

    def _matches_or(self, row: dict[str, Any], expr: str) -> bool:
        # Parse top-level comma-separated clauses (respecting parentheses)
        clauses: list[str] = []
        depth = 0
        start = 0
        for idx, ch in enumerate(expr):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            elif ch == "," and depth == 0:
                clauses.append(expr[start:idx])
                start = idx + 1
        clauses.append(expr[start:])

        for clause in clauses:
            if clause.startswith("and(") and clause.endswith(")"):
                sub = clause[4:-1].split(",")
                if all(self._eval_atom(row, atom) for atom in sub):
                    return True
            elif self._eval_atom(row, clause):
                return True
        return False

    @staticmethod
    def _coerce_comparable(val: Any) -> Any:
        if isinstance(val, datetime):
            return val if val.tzinfo is not None else val.replace(tzinfo=timezone.utc)
        if isinstance(val, str):
            try:
                parsed = datetime.fromisoformat(val.replace("Z", "+00:00"))
                return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=timezone.utc)
            except ValueError:
                return val
        return val

    def _matches(self, row: dict[str, Any]) -> bool:
        for op, col, val in self._filters:
            if op == "eq" and row.get(col) != val:
                return False
            if op == "neq" and row.get(col) == val:
                return False
            if op == "is":
                if val == "null" and row.get(col) is not None:
                    return False
                if val == "not.null" and row.get(col) is None:
                    return False
            if op == "gt":
                row_val = row.get(col)
                if row_val is None:
                    return False
                try:
                    if not (self._coerce_comparable(row_val) > self._coerce_comparable(val)):
                        return False
                except TypeError:
                    return False
            if op == "in" and row.get(col) not in val:
                return False
        if self._or_expr is not None and not self._matches_or(row, self._or_expr):
            return False
        return True

    def execute(self) -> _FakeExecResult:
        rows = self._tables.setdefault(self._table, [])
        if self._insert_rows is not None:
            inserted = []
            for item in self._insert_rows:
                item.setdefault("id", str(uuid4()))
                item.setdefault("created_at", "2026-12-16T05:30:00Z")
                item.setdefault("updated_at", "2026-12-16T05:30:00Z")
                rows.append(item)
                inserted.append(item)
            return _FakeExecResult(data=inserted)

        if self._update_data is not None:
            updated = []
            for row in rows:
                if self._matches(row):
                    row.update(self._update_data)
                    updated.append(row)
            return _FakeExecResult(data=updated)

        matched = [dict(r) for r in rows if self._matches(r)]
        if self._order_col:
            matched.sort(key=lambda r: str(r.get(self._order_col, "")), reverse=self._order_desc)
        total_count = len(matched) if self._want_count else None
        if self._range is not None:
            start, end = self._range
            matched = matched[start : end + 1]
        elif self._limit is not None:
            matched = matched[: self._limit]
        return _FakeExecResult(data=matched, count=total_count)


class _FakeRpcCall:
    def __init__(self, client: "FakeSupabaseClient", fn_name: str, params: dict[str, Any]) -> None:
        self._client = client
        self._fn_name = fn_name
        self._params = params

    def execute(self) -> Any:
        return self._client._exec_rpc(self._fn_name, self._params)


class FakeSupabaseClient:
    def __init__(self) -> None:
        self.tables: dict[str, list[dict[str, Any]]] = {}
        self._lock = RLock()
        self.rpc_errors: dict[str, Exception] = {}

    def table(self, name: str) -> _FakeTableQuery:
        return _FakeTableQuery(name, self.tables)

    def rpc(self, fn_name: str, params: dict[str, Any]) -> _FakeRpcCall:
        return _FakeRpcCall(self, fn_name, params)

    def _exec_rpc(self, fn_name: str, params: dict[str, Any]) -> Any:
        with self._lock:
            if fn_name in self.rpc_errors:
                raise self.rpc_errors[fn_name]
            snapshot = copy.deepcopy(self.tables)
            try:
                if fn_name == "complete_feedback_retention_job_atomic":
                    result = self._rpc_complete_retention_job(params)
                elif fn_name == "create_incident_idempotent":
                    result = self._rpc_create_incident_idempotent(params)
                else:
                    raise RuntimeError(f"PGRST202: Could not find the function public.{fn_name}")
            except Exception:
                self.tables.clear()
                self.tables.update(snapshot)
                raise
            return _FakeExecResult(data=result)  # type: ignore[arg-type]

    def _rpc_complete_retention_job(self, params: dict[str, Any]) -> dict[str, Any]:
        claim_token = params.get("p_claim_token")
        if not claim_token or not str(claim_token).strip():
            raise RuntimeError("STALE_WORKER_CLAIM: claim_token is required (40001)")
        # Mirror PostgreSQL server clock now(); ignore client-supplied p_now.
        eff_now = datetime.now(timezone.utc)
        jobs = self.tables.setdefault("feedback_retention_jobs", [])
        job = next(
            (
                row
                for row in jobs
                if row.get("id") == params["p_job_id"]
                and row.get("organization_id") == params["p_organization_id"]
                and row.get("feedback_id") == params["p_feedback_id"]
            ),
            None,
        )
        if job is None:
            raise RuntimeError("RETENTION_JOB_NOT_FOUND")
        lease_exp = job.get("lease_expires_at")
        if (
            job.get("incident_id") != params["p_incident_id"]
            or job.get("status") != "claimed"
            or job.get("claim_token") != claim_token
            or lease_exp is None
            or not (_FakeTableQuery._coerce_comparable(lease_exp) > eff_now)
        ):
            raise RuntimeError("STALE_WORKER_CLAIM: lease expired or reclaimed (40001)")

        mem_rows = self.tables.setdefault("memory_references", [])
        existing_mem = next(
            (
                row
                for row in reversed(mem_rows)
                if row.get("organization_id") == params["p_organization_id"]
                and row.get("incident_id") == params["p_incident_id"]
                and row.get("feedback_id") == params["p_feedback_id"]
                and row.get("operation") == "retain"
            ),
            None,
        )
        existing_ref_id = params.get("p_existing_memory_reference_id")
        if existing_mem is None:
            if existing_ref_id is not None:
                raise RuntimeError(
                    f"MISSING_MEMORY_REFERENCE: existing memory reference {existing_ref_id} not found"
                )
            existing_mem = {
                "id": str(uuid4()),
                "organization_id": params["p_organization_id"],
                "incident_id": params["p_incident_id"],
                "feedback_id": params["p_feedback_id"],
                "bank_id": params["p_bank_id"],
                "operation": "retain",
                "hindsight_document_id": params["p_hindsight_document_id"],
                "verified": bool(params.get("p_verified", False)),
                "summary": params.get("p_summary"),
                "metadata": dict(params.get("p_metadata") or {}),
                "created_at": eff_now.isoformat(),
            }
            mem_rows.append(existing_mem)
        elif existing_ref_id is not None and existing_ref_id not in (
            existing_mem.get("hindsight_document_id"),
            existing_mem.get("id"),
        ):
            raise RuntimeError(
                f"MISSING_MEMORY_REFERENCE: existing memory reference {existing_ref_id} mismatch"
            )

        mem_ref_id = (
            existing_ref_id
            or existing_mem.get("hindsight_document_id")
            or params["p_hindsight_document_id"]
            or existing_mem.get("id")
        )

        fb_rows = self.tables.setdefault("incident_feedback", [])
        updated_fb_count = 0
        for row in fb_rows:
            if (
                row.get("id") == params["p_feedback_id"]
                and row.get("organization_id") == params["p_organization_id"]
            ):
                row["retained_in_memory"] = True
                updated_fb_count += 1
        if updated_fb_count != 1:
            raise RuntimeError(f"FEEDBACK_UPDATE_ZERO_ROWS: got {updated_fb_count}")

        job.update(
            {
                "status": "completed",
                "claim_token": None,
                "lease_expires_at": None,
                "hindsight_document_id": params["p_hindsight_document_id"],
                "memory_reference_id": mem_ref_id,
                "last_error": None,
                "updated_at": eff_now.isoformat(),
            }
        )
        return {
            "job": dict(job),
            "memory_reference": dict(existing_mem) if existing_mem else None,
            "memory_reference_id": mem_ref_id,
            "feedback_retained": True,
        }

    def _rpc_create_incident_idempotent(self, params: dict[str, Any]) -> dict[str, Any]:
        members = self.tables.setdefault("organization_members", [])
        is_member = any(
            row.get("user_id") == params["p_user_id"]
            and row.get("organization_id") == params["p_organization_id"]
            for row in members
        )
        if not is_member:
            raise RuntimeError("FORBIDDEN: user is not a member (42501)")

        # Mirror PostgreSQL server clock now(); ignore client-supplied p_now.
        eff_now = datetime.now(timezone.utc)
        now_iso = eff_now.isoformat()
        now_dt = eff_now
        fp = str(params.get("p_request_fingerprint") or "")
        if len(fp) != 64 or any(ch not in "0123456789abcdef" for ch in fp):
            raise RuntimeError("INVALID_FINGERPRINT: must be 64 lowercase hex chars (22023)")
        ttl = max(int(params.get("p_ttl_seconds") or 86400), 60)
        keys = self.tables.setdefault("incident_idempotency_keys", [])
        incidents = self.tables.setdefault("incidents", [])
        existing = next(
            (
                row
                for row in keys
                if row.get("organization_id") == params["p_organization_id"]
                and row.get("idempotency_key") == params["p_idempotency_key"]
            ),
            None,
        )
        if existing is not None:
            exp = _FakeTableQuery._coerce_comparable(existing["expires_at"])
            if exp > eff_now:
                if existing["request_fingerprint"] != params["p_request_fingerprint"]:
                    raise RuntimeError("IDEMPOTENCY_CONFLICT: payload mismatch (23505)")
                inc = next(
                    (
                        row
                        for row in incidents
                        if row.get("id") == existing["incident_id"]
                        and row.get("organization_id") == params["p_organization_id"]
                    ),
                    None,
                )
                if inc is not None:
                    return {"replayed": True, "incident": dict(inc)}
            keys.remove(existing)

        incident = {
            "id": str(uuid4()),
            "organization_id": params["p_organization_id"],
            "created_by": params["p_user_id"],
            "title": params["p_title"],
            "service_name": params["p_service_name"],
            "environment": params["p_environment"],
            "description": params["p_description"],
            "error_logs": params["p_error_logs"],
            "reported_severity": params.get("p_reported_severity"),
            "classified_severity": None,
            "status": "open",
            "metadata": dict(params.get("p_metadata") or {}),
            "created_at": now_iso,
            "updated_at": now_iso,
        }
        incidents.append(incident)
        keys.append(
            {
                "id": str(uuid4()),
                "organization_id": params["p_organization_id"],
                "idempotency_key": params["p_idempotency_key"],
                "request_fingerprint": params["p_request_fingerprint"],
                "incident_id": incident["id"],
                "created_by": params["p_user_id"],
                "expires_at": (now_dt + timedelta(seconds=ttl)).isoformat(),
                "created_at": now_iso,
                "updated_at": now_iso,
            }
        )
        return {"replayed": False, "incident": dict(incident)}


def test_supabase_auth_verifier_handles_valid_invalid_and_unavailable(
    monkeypatch: pytest.MonkeyPatch,
    user_id: UUID,
) -> None:
    settings = Settings(
        SUPABASE_URL="https://demo-project.supabase.co",
        SUPABASE_ANON_KEY="anon-test-key",
    )
    verifier = SupabaseAuthVerifier(settings=settings)

    original_httpx_client = httpx.Client

    def _mock_client_factory(status_code: int, payload: dict[str, Any]):
        transport = httpx.MockTransport(
            lambda _request: httpx.Response(
                status_code=status_code,
                json=payload,
            )
        )
        return original_httpx_client(transport=transport)

    # Valid token
    monkeypatch.setattr(
        httpx,
        "Client",
        lambda **kwargs: _mock_client_factory(
            200,
            {"id": str(user_id), "email": "sre@example.com"},
        ),
    )
    auth_user = verifier.verify_token("valid-token")
    assert auth_user.user_id == user_id
    assert auth_user.email == "sre@example.com"

    # Rejected token -> 401
    monkeypatch.setattr(
        httpx,
        "Client",
        lambda **kwargs: _mock_client_factory(
            401,
            {"msg": "Invalid JWT"},
        ),
    )
    with pytest.raises(AppError) as exc_401:
        verifier.verify_token("bad-token")
    assert exc_401.value.status_code == 401

    # Unconfigured auth -> 503
    unconfigured = SupabaseAuthVerifier(settings=Settings(SUPABASE_URL=""))
    with pytest.raises(AppError) as exc_503:
        unconfigured.verify_token("any-token")
    assert exc_503.value.status_code == 503


def test_supabase_repository_crud_and_metrics_with_mocked_client(
    org_id: UUID,
    user_id: UUID,
) -> None:
    fake_supa = FakeSupabaseClient()
    fake_supa.tables["organization_members"] = [
        {"id": str(uuid4()), "organization_id": str(org_id), "user_id": str(user_id), "role": "member"}
    ]
    repo = SupabaseIncidentRepository(
        settings=Settings(
            SUPABASE_URL="https://demo-project.supabase.co",
            SUPABASE_SERVICE_ROLE_KEY="service-role-test",
        ),
        client=fake_supa,
    )

    assert repo.is_org_member(user_id, org_id) is True
    assert repo.get_user_organization_ids(user_id) == [org_id]

    created = repo.create_incident(
        user_id,
        IncidentCreateRequest(
            organization_id=org_id,
            title="Checkout API returning 503",
            service_name="payment-service",
            environment=Environment.PRODUCTION,
            description="Repeated 503 errors on checkout endpoint.",
            error_logs="ERROR HikariPool-1 timeout",
            reported_severity=Severity.HIGH,
            metadata={"region": "ap-south-1"},
        ),
    )
    assert created.service_name == "payment-service"
    fetched = repo.get_incident(created.incident_id, organization_id=org_id, user_id=user_id)
    assert fetched is not None
    assert fetched.incident_id == created.incident_id

    metrics = repo.get_metrics(org_id, user_id=user_id)
    assert metrics.total_incidents == 1
    assert metrics.severity_breakdown.high == 1


def test_duplicate_detection_org_scoped_normalized_and_feedback_edge_cases(
    api_client: TestClient,
    memory_repo: InMemoryIncidentRepository,
    mock_memory_adapter: MockMemoryAdapter,
    test_settings: Settings,
    org_id: UUID,
    other_org_id: UUID,
    user_id: UUID,
) -> None:
    # Seed an active incident in ANOTHER organization with same service/logs (must NOT trigger duplicate)
    other_owner = uuid4()
    memory_repo.add_membership(other_owner, other_org_id, role="owner")
    memory_repo.create_incident(
        other_owner,
        IncidentCreateRequest(
            organization_id=other_org_id,
            title="Other org checkout pool timeout",
            service_name="payment-service",
            environment=Environment.PRODUCTION,
            description="Another org incident on same service.",
            error_logs="ERROR HikariPool-1 timeout",
        ),
    )

    # Create first active incident in caller org with mixed casing/underscores
    resp1 = api_client.post(
        "/api/v1/incidents",
        json={
            "organization_id": str(org_id),
            "title": "Checkout DB pool timeout",
            "service_name": "Payment_Service",
            "environment": "production",
            "description": "Checkout endpoint timing out on database pool.",
            "error_logs": "ERROR HikariPool-1 - Connection is not available",
        },
    )
    assert resp1.status_code == 201
    inc1_id = resp1.json()["incident_id"]

    # Create unrelated incident on same service with distinct log signature (401 auth error)
    unrelated_resp = api_client.post(
        "/api/v1/incidents",
        json={
            "organization_id": str(org_id),
            "title": "Payment gateway unauthorized signature",
            "service_name": "payment-service",
            "environment": "production",
            "description": "Gateway returning 401 unauthorized due to clock skew.",
            "error_logs": "ERROR 401 Unauthorized invalid token",
        },
    )
    assert unrelated_resp.status_code == 201
    unrelated_id = unrelated_resp.json()["incident_id"]
    unrelated_analysis = api_client.post(
        f"/api/v1/incidents/{unrelated_id}/analyze",
        json={"memory_enabled": False, "include_reflect": False},
    )
    assert unrelated_analysis.status_code == 200
    assert not any(
        "Potential duplicate active incident" in w
        for w in unrelated_analysis.json()["warnings"]
    )

    # Create second active incident with normalized service name and matching log signature
    resp2 = api_client.post(
        "/api/v1/incidents",
        json={
            "organization_id": str(org_id),
            "title": "Spike in checkout failures",
            "service_name": "payment-service",
            "environment": "production",
            "description": "Checkout endpoint experiencing another timeout spike.",
            "error_logs": "ERROR HikariPool-1 - Connection is not available after 30000ms",
        },
    )
    assert resp2.status_code == 201
    inc2_id = resp2.json()["incident_id"]

    analyze_resp = api_client.post(
        f"/api/v1/incidents/{inc2_id}/analyze",
        json={"memory_enabled": False, "include_reflect": False},
    )
    assert analyze_resp.status_code == 200
    body = analyze_resp.json()
    assert any("Potential duplicate active incident" in w and inc1_id in w for w in body["warnings"])
    assert not any(unrelated_id in w for w in body["warnings"])

    # Feedback with retain_in_memory=False and outcome=partially_resolved
    fb_resp = api_client.post(
        f"/api/v1/incidents/{inc2_id}/feedback",
        json={
            "outcome": "partially_resolved",
            "confirmed_root_cause": "Secret password=MyRawPassword123 in notes",
            "recommendation_helpful": False,
            "retain_in_memory": False,
        },
    )
    assert fb_resp.status_code == 201
    assert fb_resp.json()["memory_retained"] is False
    assert api_client.get(f"/api/v1/incidents/{inc2_id}").json()["status"] != "resolved"

    # Feedback referencing unknown analysis_id -> 404
    bad_fb = api_client.post(
        f"/api/v1/incidents/{inc2_id}/feedback",
        json={
            "analysis_id": str(uuid4()),
            "outcome": "resolved",
            "retain_in_memory": False,
        },
    )
    assert bad_fb.status_code == 404


def test_request_id_header_and_500_error_envelope() -> None:
    app = create_app()

    @app.get("/_test_boom")
    def _boom() -> None:
        raise RuntimeError("sensitive internal database failure must not leak")

    client = TestClient(app, raise_server_exceptions=False)
    res = client.get("/_test_boom", headers={"X-Request-ID": "req_custom_trace"})
    assert res.status_code == 500
    assert res.headers["X-Request-ID"] == "req_custom_trace"
    err = res.json()["error"]
    assert err["code"] == "INTERNAL_SERVER_ERROR"
    assert err["request_id"] == "req_custom_trace"
    assert "sensitive internal database failure" not in err["message"]


def test_failed_groq_analysis_preserves_prior_success_and_keeps_audit_record(
    memory_repo: InMemoryIncidentRepository,
    user_id: UUID,
    org_id: UUID,
) -> None:
    from backend.app.schemas.analysis import AnalyzeIncidentRequest

    req = httpx.Request("POST", "https://api.groq.com/openai/v1/chat/completions")
    inc = memory_repo.create_incident(
        user_id,
        IncidentCreateRequest(
            organization_id=org_id,
            title="Database latency alert",
            service_name="orders-service",
            environment=Environment.PRODUCTION,
            description="Orders API latency elevated.",
            error_logs="ERROR HikariPool-1 timeout",
            reported_severity=Severity.HIGH,
        ),
    )

    # First run succeeds
    success_agent = IncidentAgentService(
        repository=memory_repo,
        memory_adapter=MockMemoryAdapter(),
        groq_analyzer=GroqIncidentAnalyzer(
            settings=Settings(GROQ_API_KEY="dummy-key"),
            client=FakeGroqSDKClient(),  # type: ignore[arg-type]
        ),
    )
    first_result = success_agent.analyze_incident(
        inc,
        AnalyzeIncidentRequest(memory_enabled=False, include_reflect=False),
        user_id=user_id,
        persist=True,
    )
    assert first_result.analysis_status == "completed"
    refreshed_inc = memory_repo.get_incident(inc.incident_id, user_id=user_id, organization_id=org_id)
    assert refreshed_inc is not None
    assert refreshed_inc.status == "investigating"
    prior_severity = refreshed_inc.classified_severity

    # Second run fails -> must NOT overwrite severity/status or previous latest_analysis
    failing_agent = IncidentAgentService(
        repository=memory_repo,
        memory_adapter=MockMemoryAdapter(),
        groq_analyzer=GroqIncidentAnalyzer(
            settings=Settings(GROQ_API_KEY="dummy-key", GROQ_FALLBACK_MODEL=""),
            client=FakeGroqSDKClient(responses=[APITimeoutError(request=req)]),  # type: ignore[arg-type]
        ),
    )
    failed_result = failing_agent.analyze_incident(
        refreshed_inc,
        AnalyzeIncidentRequest(memory_enabled=False, include_reflect=False),
        user_id=user_id,
        persist=True,
    )
    assert failed_result.analysis_status == "failed"

    after_failure = memory_repo.get_incident(inc.incident_id, user_id=user_id, organization_id=org_id)
    assert after_failure is not None
    assert after_failure.classified_severity == prior_severity
    assert after_failure.status == "investigating"

    # Previous successful analysis preserved as latest_analysis
    latest = memory_repo.get_latest_analysis(inc.incident_id, user_id=user_id, organization_id=org_id)
    assert latest is not None
    assert latest.analysis_id == first_result.analysis_id

    # Failed analysis record remains persisted for auditing
    audited_failed = memory_repo.get_analysis(failed_result.analysis_id, user_id=user_id, organization_id=org_id)
    assert audited_failed is not None
    assert audited_failed.analysis_status == "failed"
