"""Lightweight deterministic intent classifier for automatic user message intake.

Runs locally in sub-millisecond time before invoking Groq or creating incidents, so
ordinary conversation never triggers unnecessary LLM calls or fake incident records.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from backend.app.core.sanitization import redact_for_external
from backend.app.schemas.common import Severity
from backend.app.schemas.messages import ConversationTurn, MessageIntent

_LOG_LINE_RE = re.compile(
    r"(?:\b(?:ERROR|FATAL|CRITICAL|WARN(?:ING)?|TRACE|EXCEPTION|Traceback|HTTP\s+5\d\d|HikariPool)\b|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})",
    re.IGNORECASE,
)

_SERVICE_HINT_RE = re.compile(
    r"\b([a-z][a-z0-9]*(?:-[a-z0-9]+){0,3}-(?:service|api|worker|gateway|db|database|auth|proxy|scheduler|queue))\b",
    re.IGNORECASE,
)

_INTENT_PATTERNS: dict[MessageIntent, list[tuple[str, re.Pattern[str], float]]] = {
    MessageIntent.SECURITY_INCIDENT: [
        ("data_breach", re.compile(r"\b(data\s+breach|breached|exfiltrat(?:ed|ion|ing)|ransomware|malware|backdoor|rootkit)\b", re.I), 0.9),
        ("unauthorized_access", re.compile(r"\b(unauthorized\s+access|account\s+takeover|compromised\s+(?:account|key|secret|token|credential|host|server)|stolen\s+(?:key|token|credential)|leaked\s+(?:key|secret|token|credential))\b", re.I), 0.9),
        ("injection_exploit", re.compile(r"\b(sql\s+injection|sqli|\bxss\b|cross[- ]site\s+scripting|rce|remote\s+code\s+execution|privilege\s+escalation|ssrf|csrf|command\s+injection|zero[- ]day|ddos)\b", re.I), 0.88),
        ("active_intrusion", re.compile(r"\b(intrusion|attacker|exploit(?:ed|ing)|webshell|reverse\s+shell|crypto[- ]?miner)\b", re.I), 0.85),
    ],
    MessageIntent.THREAT_REPORT: [
        ("cve_advisory", re.compile(r"\b(CVE-\d{4}-\d{4,}|security\s+advisory|vulnerability\s+report|zero[- ]day\s+advisory)\b", re.I), 0.88),
        ("threat_intel", re.compile(r"\b(threat\s+(?:report|intel|intelligence|actor|campaign)|indicator\s+of\s+compromise|\biocs?\b|\bapt\d*\b|phishing\s+campaign|malicious\s+(?:domain|url|ip|hash|payload|package)|supply[- ]chain\s+attack)\b", re.I), 0.86),
    ],
    MessageIntent.SUSPICIOUS_ACTIVITY: [
        ("brute_force", re.compile(r"\b(brute[- ]?force|credential\s+stuffing|password\s+spray(?:ing)?|failed\s+(?:login|auth)\s+spike|multiple\s+failed\s+logins?)\b", re.I), 0.84),
        ("anomaly", re.compile(r"\b(suspicious\s+(?:activity|login|request|traffic|ip|user|process|behavior)|unusual\s+(?:login|traffic|access|spike|outbound|download)|anomal(?:y|ous)\s+(?:traffic|login|request|behavior)|port\s+scan(?:ning)?|reconnaissance|unexpected\s+outbound)\b", re.I), 0.82),
    ],
    MessageIntent.SYSTEM_FAILURE: [
        ("crash_oom", re.compile(r"\b(outage|system\s+down|service\s+down|database\s+down|db\s+down|oomkilled|out\s+of\s+memory|heap\s+space|segfault|kernel\s+panic|crashloopbackoff|crash\s+loop|crashed|fatal\s+exception)\b", re.I), 0.88),
        ("connectivity_failure", re.compile(r"\b(hikaripool|connection\s+is\s+not\s+available|pool\s+exhausted|too\s+many\s+connections|connection\s+refused|disk\s+full|deadlock|node\s+notready)\b", re.I), 0.86),
    ],
    MessageIntent.OPERATIONAL_INCIDENT: [
        ("http_5xx_timeout", re.compile(r"\b(500|502|503|504|http\s+5\d\d|service\s+unavailable|bad\s+gateway|gateway\s+timeout|internal\s+server\s+error|timed?\s*out|timeout(?:s)?|deadline\s+exceeded)\b", re.I), 0.8),
        ("degradation", re.compile(r"\b(latency\s+spike|high\s+latency|error\s+rate|failing\s+(?:requests?|jobs?|payments?|checkout|login|deploys?)|degraded|incident|alert\s+firing|sev[- ]?[123]|p[012]\s+alert|queue\s+backlog|packet\s+loss|deployment\s+regression|cannot\s+check\s*out|can'?t\s+check\s*out|users?\s+(?:can'?t|cannot|unable\s+to))\b", re.I), 0.78),
        ("resource_saturation", re.compile(r"\b(high\s+cpu|cpu\s+spike|memory\s+leak|replication\s+lag|429|rate\s+limit(?:ed|ing)?)\b", re.I), 0.72),
    ],
    MessageIntent.INCIDENT_UPDATE: [
        ("explicit_update", re.compile(r"^\s*(?:update|status\s+update|incident\s+update|follow[- ]?up\s+update)\s*[:\-]", re.I), 0.88),
        ("progress_marker", re.compile(r"\b(we\s+(?:restarted|rolled\s+back|scaled|patched|disabled|isolated|mitigated)|rollback\s+(?:completed|done)|still\s+seeing|latency\s+(?:dropped|recovered|normal)|issue\s+is\s+(?:mitigated|resolved)|confirmed\s+root\s+cause|fix\s+deployed|post[- ]?rollback)\b", re.I), 0.76),
    ],
    MessageIntent.FOLLOW_UP_MESSAGE: [
        ("follow_up_question", re.compile(r"^\s*(?:what\s+(?:about|else|should\s+we|did\s+we|next)|why\s+did\s+(?:that|it|this)|can\s+you\s+(?:explain|elaborate|summarize|recap|clarify)|how\s+(?:do\s+we|should\s+we)\s+(?:verify|check|fix|mitigate)|any\s+(?:similar|past|prior)|recap|summarize|elaborate|tell\s+me\s+more)\b", re.I), 0.75),
    ],
}

_GENERAL_CHAT_RE = re.compile(
    r"^\s*(?:hi|hello|hey|good\s+(?:morning|afternoon|evening)|thanks|thank\s+you|thx|ok|okay|cool|great|got\s+it|bye|goodbye|help|what\s+can\s+you\s+do|who\s+are\s+you|how\s+are\s+you|test|ping)\b[!?. \t]*$",
    re.I,
)

_INTENT_LABELS: dict[MessageIntent, str] = {
    MessageIntent.SECURITY_INCIDENT: "Security Incident",
    MessageIntent.OPERATIONAL_INCIDENT: "Operational Incident",
    MessageIntent.SUSPICIOUS_ACTIVITY: "Suspicious Activity",
    MessageIntent.SYSTEM_FAILURE: "System Failure",
    MessageIntent.THREAT_REPORT: "Threat Report",
    MessageIntent.GENERAL_CONVERSATION: "General Conversation",
    MessageIntent.FOLLOW_UP_MESSAGE: "Follow-Up Message",
    MessageIntent.INCIDENT_UPDATE: "Incident Update",
}


@dataclass(frozen=True, slots=True)
class ClassificationResult:
    """Result returned by deterministic message intent classification."""

    intent: MessageIntent
    confidence: float
    matched_signals: list[str]
    has_log_evidence: bool


def classify_message(
    message: str,
    *,
    error_logs: str | None = None,
    incident_id_attached: bool = False,
    conversation_history: list[ConversationTurn] | None = None,
) -> ClassificationResult:
    """Classify an incoming user message into one of the 8 supported intents."""
    text = (message or "").strip()
    logs = (error_logs or "").strip()
    combined = f"{text}\n{logs}".strip() if logs else text
    has_log_evidence = bool(logs or _LOG_LINE_RE.search(text))
    has_context = incident_id_attached or bool(conversation_history)

    # Check explicit greetings/chatter first when no error logs or technical signals exist.
    if not logs and _GENERAL_CHAT_RE.match(text):
        return ClassificationResult(
            intent=MessageIntent.GENERAL_CONVERSATION,
            confidence=0.95,
            matched_signals=["greeting_or_chatter"],
            has_log_evidence=False,
        )

    best_intent: MessageIntent | None = None
    best_score = 0.0
    best_signals: list[str] = []

    priority_order = (
        MessageIntent.SECURITY_INCIDENT,
        MessageIntent.THREAT_REPORT,
        MessageIntent.SUSPICIOUS_ACTIVITY,
        MessageIntent.SYSTEM_FAILURE,
        MessageIntent.OPERATIONAL_INCIDENT,
        MessageIntent.INCIDENT_UPDATE,
        MessageIntent.FOLLOW_UP_MESSAGE,
    )

    scores: dict[MessageIntent, tuple[float, list[str]]] = {}
    for intent in priority_order:
        matched: list[str] = []
        max_w = 0.0
        for label, pattern, weight in _INTENT_PATTERNS[intent]:
            if pattern.search(combined):
                matched.append(label)
                if weight > max_w:
                    max_w = weight
        if matched:
            bonus = min(0.09, 0.03 * (len(matched) - 1))
            scores[intent] = (min(0.99, round(max_w + bonus, 2)), matched)

    # If the user explicitly attached an incident_id and wrote an update/follow-up,
    # prefer INCIDENT_UPDATE / FOLLOW_UP_MESSAGE unless a brand-new high-confidence security breach appears.
    if incident_id_attached and MessageIntent.INCIDENT_UPDATE in scores:
        update_score, update_signals = scores[MessageIntent.INCIDENT_UPDATE]
        sec_score = scores.get(MessageIntent.SECURITY_INCIDENT, (0.0, []))[0]
        if sec_score < 0.88:
            return ClassificationResult(
                intent=MessageIntent.INCIDENT_UPDATE,
                confidence=min(0.97, round(max(update_score, 0.86), 2)),
                matched_signals=update_signals,
                has_log_evidence=has_log_evidence,
            )

    if has_context and MessageIntent.FOLLOW_UP_MESSAGE in scores:
        fu_score, fu_signals = scores[MessageIntent.FOLLOW_UP_MESSAGE]
        has_new_incident_signal = any(
            i in scores
            for i in (
                MessageIntent.SECURITY_INCIDENT,
                MessageIntent.THREAT_REPORT,
                MessageIntent.SUSPICIOUS_ACTIVITY,
                MessageIntent.SYSTEM_FAILURE,
                MessageIntent.OPERATIONAL_INCIDENT,
            )
        )
        if not has_new_incident_signal and not logs:
            return ClassificationResult(
                intent=MessageIntent.FOLLOW_UP_MESSAGE,
                confidence=min(0.95, round(max(fu_score, 0.8), 2)),
                matched_signals=fu_signals,
                has_log_evidence=has_log_evidence,
            )

    for intent in priority_order:
        if intent not in scores:
            continue
        score, signals = scores[intent]
        # Avoid classifying standalone questions without context as follow_up_message.
        if intent == MessageIntent.FOLLOW_UP_MESSAGE and not has_context:
            continue
        # Only treat update markers as incident_update when referencing an incident or containing progress language.
        if intent == MessageIntent.INCIDENT_UPDATE and not incident_id_attached and "explicit_update" not in signals:
            continue
        if score > best_score:
            best_score = score
            best_intent = intent
            best_signals = signals

    if best_intent is not None:
        return ClassificationResult(
            intent=best_intent,
            confidence=best_score,
            matched_signals=best_signals,
            has_log_evidence=has_log_evidence,
        )

    if logs:
        return ClassificationResult(
            intent=MessageIntent.OPERATIONAL_INCIDENT,
            confidence=0.72,
            matched_signals=["attached_error_logs"],
            has_log_evidence=True,
        )

    if _LOG_LINE_RE.search(text):
        return ClassificationResult(
            intent=MessageIntent.OPERATIONAL_INCIDENT,
            confidence=0.7,
            matched_signals=["embedded_log_signature"],
            has_log_evidence=True,
        )

    if has_context and text.endswith("?"):
        return ClassificationResult(
            intent=MessageIntent.FOLLOW_UP_MESSAGE,
            confidence=0.68,
            matched_signals=["contextual_question"],
            has_log_evidence=False,
        )

    return ClassificationResult(
        intent=MessageIntent.GENERAL_CONVERSATION,
        confidence=0.65,
        matched_signals=["no_incident_signals"],
        has_log_evidence=False,
    )


def infer_service_name(message: str, explicit_service_name: str | None = None) -> str:
    """Resolve a clean service name without fabricating fake internal hostnames."""
    if explicit_service_name and explicit_service_name.strip():
        return redact_for_external(explicit_service_name.strip())[:100]
    match = _SERVICE_HINT_RE.search(message or "")
    if match:
        return redact_for_external(match.group(1).lower())[:100]
    return "unspecified-service"


def infer_severity(
    intent: MessageIntent,
    message: str,
    error_logs: str | None = None,
) -> Severity:
    """Choose a sensible initial reported severity before Groq classification."""
    combined = f"{message}\n{error_logs or ''}"
    if re.search(
        r"\b(data\s+breach|ransomware|exfiltrat|account\s+takeover|rce|remote\s+code\s+execution|outage|sev[- ]?1|p0|p1|database\s+down|production\s+down|critical)\b",
        combined,
        re.I,
    ):
        return Severity.CRITICAL
    if intent in (MessageIntent.SECURITY_INCIDENT, MessageIntent.SYSTEM_FAILURE):
        return Severity.HIGH
    if intent in (MessageIntent.THREAT_REPORT, MessageIntent.SUSPICIOUS_ACTIVITY):
        return Severity.HIGH if re.search(r"\b(active|exploit|brute[- ]?force|credential\s+stuffing|high)\b", combined, re.I) else Severity.MEDIUM
    if re.search(r"\b(503|502|504|500|timeout|hikaripool|oomkilled|high|sev[- ]?2)\b", combined, re.I):
        return Severity.HIGH
    return Severity.MEDIUM


def build_incident_title(intent: MessageIntent, message: str) -> str:
    """Build a concise, sanitized title (3-200 chars) from the first line of the message."""
    first_line = next((ln.strip() for ln in (message or "").splitlines() if ln.strip()), "")
    cleaned = redact_for_external(first_line)
    if len(cleaned) < 3:
        cleaned = f"{_INTENT_LABELS.get(intent, 'Incident')} reported via AI intake"
    return cleaned[:195]
