"""Hindsight recall operations for retrieving relevant historical incident evidence."""

from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timezone
from typing import Any

from memory.client import (
    HindsightMemoryClient,
    build_org_bank_id,
    ensure_sync_event_loop,
    sanitize_provider_error,
)
from memory.redaction import redact_sensitive_text, sanitize_untrusted_text
from memory.schemas import MemoryOperationStatus, MemoryRecord, RecallQuery, RecallResult

logger = logging.getLogger("sentinel.memory")


def _parse_datetime(value: Any) -> datetime | None:
    """Parse an ISO timestamp string or datetime safely into UTC."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
    if isinstance(value, str):
        cleaned = value.strip()
        if not cleaned:
            return None
        if cleaned.endswith("Z"):
            cleaned = cleaned[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(cleaned)
            return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            return None
    return None


def _extract_tag_value(tags: list[str], prefix: str) -> str | None:
    """Return the value portion of the first tag matching ``prefix``."""
    for tag in tags:
        if tag.startswith(prefix):
            val = tag[len(prefix) :].strip()
            if val:
                return val
    return None


def _extract_relevance_score(item: Any) -> float | None:
    """Extract and clamp relevance score into [0.0, 1.0]."""
    scores = getattr(item, "scores", None)
    raw_score: Any = None
    if scores is not None:
        for attr in ("final", "reranker", "semantic", "keyword"):
            val = getattr(scores, attr, None)
            if val is not None:
                raw_score = val
                break
    elif hasattr(item, "relevance_score"):
        raw_score = getattr(item, "relevance_score", None)

    if raw_score is None:
        return None
    try:
        numeric = float(raw_score)
    except (TypeError, ValueError):
        return None
    return max(0.0, min(1.0, numeric))


def _map_sdk_recall_item(item: Any) -> MemoryRecord:
    """Convert an SDK ``RecallResult`` item into a sanitized ``MemoryRecord``."""
    raw_meta = getattr(item, "metadata", None)
    metadata: dict[str, Any] = dict(raw_meta) if isinstance(raw_meta, dict) else {}
    raw_tags = getattr(item, "tags", None)
    tags = [str(t) for t in raw_tags] if raw_tags else []

    verified_meta = str(metadata.get("verified", "")).strip().lower()
    lower_tags = {t.strip().lower() for t in tags}
    has_unverified_marker = (
        verified_meta == "false"
        or "verified:false" in lower_tags
        or "epistemic:hypothesis" in lower_tags
    )
    verified = (
        not has_unverified_marker
        and (verified_meta == "true" or "verified:true" in lower_tags)
    )

    incident_ref = (
        metadata.get("incident_id")
        or getattr(item, "document_id", None)
        or _extract_tag_value(tags, "incident:")
    )
    service_name = metadata.get("service_name") or _extract_tag_value(tags, "service:")
    outcome = metadata.get("outcome") or _extract_tag_value(tags, "outcome:")

    recorded_at = (
        _parse_datetime(metadata.get("recorded_at"))
        or _parse_datetime(getattr(item, "occurred_start", None))
        or _parse_datetime(getattr(item, "mentioned_at", None))
    )

    return MemoryRecord(
        memory_id=str(getattr(item, "id", "")),
        incident_ref=str(incident_ref) if incident_ref else None,
        service_name=str(service_name) if service_name else None,
        text=sanitize_untrusted_text(str(getattr(item, "text", ""))),
        outcome=str(outcome) if outcome else None,
        relevance_score=_extract_relevance_score(item),
        verified=verified,
        tags=tags,
        metadata=metadata,
        recorded_at=recorded_at,
    )


def _build_recall_kwargs(
    query: RecallQuery,
    bank_id: str,
    *,
    verified_only: bool = False,
    budget: str = "mid",
) -> dict[str, Any]:
    """Construct redacted SDK arguments for Hindsight ``recall`` / ``arecall``."""
    cleaned_query = redact_sensitive_text(query.query).strip()
    cleaned_service = redact_sensitive_text(query.service_name).strip() if query.service_name else ""
    if cleaned_service and cleaned_service.lower() not in cleaned_query.lower():
        effective_query = f"[{cleaned_service}] {cleaned_query}"
    else:
        effective_query = cleaned_query

    filter_tags = [
        cleaned_tag
        for t in query.tags
        if (cleaned_tag := redact_sensitive_text(t).strip())
    ]
    if verified_only and "verified:true" not in filter_tags:
        filter_tags.append("verified:true")

    kwargs: dict[str, Any] = {
        "bank_id": bank_id,
        "query": effective_query,
        "budget": budget,
    }
    if filter_tags:
        kwargs["tags"] = filter_tags
        kwargs["tags_match"] = "all_strict" if verified_only else "any_strict"
    return kwargs


def _postprocess_recalled_items(
    response: Any,
    query: RecallQuery,
    *,
    verified_only: bool = False,
) -> list[MemoryRecord]:
    """Sanitize, filter, prioritize, and bound recalled memory records."""
    raw_results = getattr(response, "results", None) or []
    records = [_map_sdk_recall_item(item) for item in raw_results]
    if verified_only:
        records = [rec for rec in records if rec.verified]

    target_service = query.service_name.strip().lower() if query.service_name else None

    def _sort_key(rec: MemoryRecord) -> tuple[int, int, float]:
        same_service = 1 if (target_service and (rec.service_name or "").lower() == target_service) else 0
        is_verified = 1 if rec.verified else 0
        score = rec.relevance_score if rec.relevance_score is not None else 0.0
        return (same_service, is_verified, score)

    records.sort(key=_sort_key, reverse=True)
    return records[: query.max_results]


def _is_missing_bank_error(exc: Exception, bank_id: str) -> bool:
    """Return True strictly for Hindsight 404 errors stating ``bank_id`` does not exist."""
    if getattr(exc, "status", None) != 404 or not bank_id:
        return False

    raw = getattr(exc, "data", None) or getattr(exc, "body", None)
    if raw is None:
        raw = str(exc)

    detail = ""
    if isinstance(raw, dict):
        detail = str(raw.get("detail") or "").strip()
    else:
        if isinstance(raw, (bytes, bytearray)):
            text = raw.decode("utf-8", errors="replace").strip()
        else:
            text = str(raw).strip()
        try:
            parsed = json.loads(text)
        except (TypeError, ValueError):
            detail = text
        else:
            detail = str(parsed.get("detail") or "").strip() if isinstance(parsed, dict) else ""

    if not detail:
        return False

    pattern = re.compile(
        rf"(?i)^bank\s+(['\"])(?-i:{re.escape(bank_id)})\1\s+not\s+found\.?$"
    )
    return bool(pattern.fullmatch(detail))


def recall_similar_incidents(
    query: RecallQuery,
    client: HindsightMemoryClient | None = None,
    *,
    verified_only: bool = False,
    budget: str = "mid",
) -> RecallResult:
    """Recall relevant historical incidents from the organization's Hindsight bank.

    Strictly returns an empty result with ``SKIPPED_DISABLED`` when ``memory_enabled``
    is False without contacting Hindsight.
    """
    bank_id = build_org_bank_id(query.organization_id)
    if not query.memory_enabled:
        return RecallResult(
            status=MemoryOperationStatus.SKIPPED_DISABLED,
            bank_id=bank_id,
            memories=[],
        )

    owns_client = client is None
    memory_client = client or HindsightMemoryClient()
    try:
        if not memory_client.is_configured:
            return RecallResult(
                status=MemoryOperationStatus.UNAVAILABLE,
                bank_id=bank_id,
                memories=[],
                warnings=["Hindsight recall skipped: HINDSIGHT_API_KEY is not configured."],
            )

        kwargs = _build_recall_kwargs(query, bank_id=bank_id, verified_only=verified_only, budget=budget)
        try:
            ensure_sync_event_loop()
            sdk = memory_client.get_sdk_client()
            response = sdk.recall(**kwargs)
            memories = _postprocess_recalled_items(response, query, verified_only=verified_only)
            return RecallResult(
                status=MemoryOperationStatus.SUCCESS,
                bank_id=bank_id,
                memories=memories,
            )
        except Exception as exc:
            if _is_missing_bank_error(exc, bank_id):
                logger.info("Hindsight bank not initialized yet (bank_id=%s); returning empty recall.", bank_id)
                return RecallResult(
                    status=MemoryOperationStatus.SUCCESS,
                    bank_id=bank_id,
                    memories=[],
                    warnings=[
                        f"No Hindsight memories exist yet for bank '{bank_id}' "
                        "(bank is initialized on first verified feedback retention)."
                    ],
                )
            err = sanitize_provider_error(exc, memory_client.api_key)
            logger.warning("Hindsight recall failed (bank_id=%s): %s", bank_id, err)
            return RecallResult(
                status=MemoryOperationStatus.UNAVAILABLE,
                bank_id=bank_id,
                memories=[],
                warnings=[f"Hindsight recall failed gracefully: {err}"],
            )
    finally:
        if owns_client:
            memory_client.close()


async def arecall_similar_incidents(
    query: RecallQuery,
    client: HindsightMemoryClient | None = None,
    *,
    verified_only: bool = False,
    budget: str = "mid",
) -> RecallResult:
    """Async counterpart of ``recall_similar_incidents`` for FastAPI routes."""
    bank_id = build_org_bank_id(query.organization_id)
    if not query.memory_enabled:
        return RecallResult(
            status=MemoryOperationStatus.SKIPPED_DISABLED,
            bank_id=bank_id,
            memories=[],
        )

    owns_client = client is None
    memory_client = client or HindsightMemoryClient()
    try:
        if not memory_client.is_configured:
            return RecallResult(
                status=MemoryOperationStatus.UNAVAILABLE,
                bank_id=bank_id,
                memories=[],
                warnings=["Hindsight recall skipped: HINDSIGHT_API_KEY is not configured."],
            )

        kwargs = _build_recall_kwargs(query, bank_id=bank_id, verified_only=verified_only, budget=budget)
        try:
            sdk = memory_client.get_sdk_client()
            response = await sdk.arecall(**kwargs)
            memories = _postprocess_recalled_items(response, query, verified_only=verified_only)
            return RecallResult(
                status=MemoryOperationStatus.SUCCESS,
                bank_id=bank_id,
                memories=memories,
            )
        except Exception as exc:
            if _is_missing_bank_error(exc, bank_id):
                logger.info(
                    "Hindsight bank not initialized yet on async recall (bank_id=%s); returning empty recall.",
                    bank_id,
                )
                return RecallResult(
                    status=MemoryOperationStatus.SUCCESS,
                    bank_id=bank_id,
                    memories=[],
                    warnings=[
                        f"No Hindsight memories exist yet for bank '{bank_id}' "
                        "(bank is initialized on first verified feedback retention)."
                    ],
                )
            err = sanitize_provider_error(exc, memory_client.api_key)
            logger.warning("Hindsight async recall failed (bank_id=%s): %s", bank_id, err)
            return RecallResult(
                status=MemoryOperationStatus.UNAVAILABLE,
                bank_id=bank_id,
                memories=[],
                warnings=[f"Hindsight recall failed gracefully: {err}"],
            )
    finally:
        if owns_client:
            await memory_client.aclose()
