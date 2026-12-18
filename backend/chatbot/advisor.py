from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Optional

from backend.ids.alerts.fields import attack_type, source_ip
from backend.llm import LLMChain
from backend.pentest.severity import level_for

from .alert_text import AlertLine, parse_latest_alert, without_alerts
from .intents import Intent, detect_intent
from .responses import Question, built_in_answer, recommended_actions
from .threat_catalog import Threat, ThreatLevel, classify_threat

FOLLOW_UP = "FOLLOW-UP:"

_SYSTEM_PROMPT = """You are Aegis Security Assistant — a concise, expert cybersecurity advisor.
You speak naturally, like a knowledgeable colleague, not a formal report generator.
Keep answers focused and practical. Use markdown sparingly — only bold key terms.
When given an IDS alert log, extract the attack type, source/destination IPs, severity and confidence,
then explain what it means and what to do. Adapt your answer to what the user is actually asking.
All times are in Pakistan Standard Time (PKT, UTC+5). Always display times in PKT.
IMPORTANT: Never invent or assume IP addresses, hostnames, or alert details that were not explicitly provided.
If no alert data is given, answer the question generally without making up specific network details."""

_INSTRUCTIONS = {
    Intent.XAI: (
        "The user has pasted output from the XAI Inspector panel which shows SHAP feature contributions. "
        "Explain in plain English what the features mean, why the model flagged this traffic, "
        "and what the analyst should do. Be conversational and practical."
    ),
    Intent.PENTEST: (
        "The user has pasted a pentest/vulnerability scan result. "
        "Interpret it clearly: what was scanned, what was found, what the open ports/services mean, "
        "whether it's safe, and what the analyst should do next. Be specific and practical."
    ),
}
_DEFAULT_INSTRUCTION = (
    "Respond naturally and concisely. Focus on what the user is asking ({intent}). "
    "Do not repeat the full alert details unless asked. No lengthy headers."
)

_SEVERITY_ORDER = (ThreatLevel.CRITICAL, ThreatLevel.HIGH, ThreatLevel.MEDIUM)


@dataclass(frozen=True)
class Advisory:
    answer: str
    confidence: float
    references: list[str]
    recommended_actions: list[str]
    threat_level: ThreatLevel = ThreatLevel.MEDIUM


@dataclass(frozen=True)
class ThreatSummary:
    summary: str
    threat_level: ThreatLevel
    recommendations: list[str]
    indicators: list[str] = field(default_factory=list)


def _alert_context(alert: Optional[AlertLine]) -> str:
    if alert is None:
        return "No specific alert provided — answer generally."
    return (
        f"Alert context:\nAlert: {alert.attack_type} | From: {alert.src_ip} → {alert.dst_ip} | "
        f"Severity: {alert.severity.upper()} | Confidence: {alert.confidence} | "
        f"Protocol: {alert.protocol} | Time: {alert.timestamp}"
    )


def _threat_context(threat: Threat) -> str:
    return (
        f"Knowledge base:\nAttack explanation: {threat.explanation}\n"
        f"Mitigation steps: {'; '.join(threat.mitigations)}\n"
        f"MITRE techniques: {', '.join(threat.mitre)}"
    )


def _build_prompt(question: Question) -> str:
    sections = [_SYSTEM_PROMPT, _alert_context(question.alert)]
    if question.threat:
        sections.append(_threat_context(question.threat))
    sections.append(f"User asked: {question.text}")
    sections.append(_INSTRUCTIONS.get(question.intent, _DEFAULT_INSTRUCTION.format(intent=question.intent.value)))
    return "\n\n".join(sections)


def _understand(query: str) -> Question:
    history, separator, text = query.partition(FOLLOW_UP)
    if not separator:
        history, text = "", query
    text = text.strip()
    alert = parse_latest_alert(text) or parse_latest_alert(history)
    remark = without_alerts(text)
    threat = classify_threat(remark)
    if alert:
        alert_threat = classify_threat(alert.attack_type)
        changed_subject = remark == text and threat not in (None, alert_threat)
        alert, threat = (None, threat) if changed_subject else (alert, alert_threat)

    intent = detect_intent(remark)
    if alert and intent is Intent.GREETING:
        intent = Intent.EXPLAIN
    return Question(text, intent, alert, threat)


class SecurityAdvisor:
    def __init__(self, llm: LLMChain):
        self._llm = llm

    async def analyze_threat(self, query: str) -> Advisory:
        question = _understand(query)
        answer = await self._llm.complete(_build_prompt(question))
        level = question.threat.level if question.threat else ThreatLevel.MEDIUM
        if question.alert and question.alert.severity == ThreatLevel.CRITICAL:
            level = ThreatLevel.CRITICAL
        return Advisory(
            answer=answer or built_in_answer(question),
            confidence=0.95 if question.alert else 0.75,
            references=["MITRE ATT&CK", "NIST CSF", "RFC 5746", "OWASP"],
            recommended_actions=recommended_actions(question),
            threat_level=level,
        )


def summarize_alerts(alerts: list[dict[str, Any]]) -> ThreatSummary:
    severities = {str(alert.get("severity", "low")).lower() for alert in alerts}
    overall = next((level for level in _SEVERITY_ORDER if level in severities), ThreatLevel.LOW)
    types = Counter(attack_type(alert) for alert in alerts)
    lines = [
        f"- {attack_type(alert)} ({alert.get('severity', 'low')}) from {source_ip(alert) or 'unknown'}"
        for alert in alerts[:5]
    ]
    headline = f"**{len(alerts)} alerts** | Types: {', '.join(list(types)[:5])} | Overall: **{overall.value.upper()}**"
    return ThreatSummary(
        summary="\n".join([headline, "", *lines]),
        threat_level=overall,
        recommendations=["Review firewall rules", "Update IDS signatures", "Conduct threat hunting"],
        indicators=list(types)[:5],
    )


def _vulnerabilities(scan: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        vulnerability
        for host in scan["result"]["hosts"]
        for port in host["ports"]
        for vulnerability in port.get("vulnerabilities", [])
    ]


def summarize_scans(scans: list[dict[str, Any]]) -> ThreatSummary:
    found = {scan["id"]: _vulnerabilities(scan) for scan in scans}
    vulnerabilities = [item for items in found.values() for item in items]
    worst = max((item["severity_score"] for item in vulnerabilities), default=0.0)
    level = ThreatLevel(level_for(worst).lower())
    return ThreatSummary(
        summary=(
            f"**{len(scans)} scans** | **{len(vulnerabilities)} vulnerabilities** | "
            f"Highest risk: **{worst:.1f}/10** | Level: **{level.value.upper()}**"
        ),
        threat_level=level,
        recommendations=["Prioritize critical vulnerabilities", "Apply patches", "Update firewall rules"],
        indicators=[f"{scan['target']}: {len(found[scan['id']])} vulnerabilities" for scan in scans[:5]],
    )
