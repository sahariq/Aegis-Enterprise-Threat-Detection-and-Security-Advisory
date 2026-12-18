"""Built-in answers, used when no AI provider is available. One responder per intent."""

import re
from dataclasses import dataclass
from typing import Callable, Optional

from .alert_text import AlertLine, to_pkt
from .intents import Intent
from .threat_catalog import Threat, ThreatLevel


@dataclass(frozen=True)
class Question:
    text: str
    intent: Intent
    alert: Optional[AlertLine] = None
    threat: Optional[Threat] = None

    @property
    def subject(self) -> str:
        if self.alert:
            return self.alert.attack_type
        return self.threat.name if self.threat else ""

    @property
    def mitigations(self) -> tuple[str, ...]:
        return self.threat.mitigations if self.threat else _GENERIC_MITIGATIONS

    @property
    def explanation(self) -> str:
        return self.threat.explanation if self.threat else "A security threat was detected."


_GENERIC_MITIGATIONS = ("Apply vendor patches", "Update firewall rules", "Review IDS signatures")

_GREETING = (
    "Hey! I'm Aegis Security Assistant. I can help you with threat analysis, IDS alerts, pentest results, "
    "remediation steps, MITRE ATT&CK mappings, and general cybersecurity questions. What can I help you with?"
)

_ASK_FOR_CONTEXT = (
    "I can help with that. Could you give me a bit more context?\n\n"
    "- Paste an IDS alert log for specific analysis\n"
    "- Ask about a specific attack type (DDoS, phishing, SQL injection, etc.)\n"
    "- Ask for remediation steps, MITRE mappings, or incident response guidance"
)

_XAI = (
    "The XAI Inspector is showing you **why the model flagged this as {attack}**.\n\n"
    "Each feature card shows a network traffic characteristic and its SHAP value — how much it pushed the model's decision:\n\n"
    "- **Red / positive values** → pushed toward ATTACK (suspicious behaviour)\n"
    "- **Green / negative values** → pushed toward BENIGN (normal behaviour)\n\n"
    "**Packet Rate** being high means traffic is arriving faster than normal — typical of automated attacks.\n"
    "**Flow Duration** being very short means the connection was brief and machine-like, not human browsing.\n\n"
    "The combination of these features gave the model high confidence this is malicious. "
    "Ask me 'how to remediate' or 'what are the next steps' for specific guidance."
)

_PENTEST_NOTES = (
    "**What to know:**\n"
    "- **'No Known Vulnerabilities'** means no public CVEs match this service version — but it doesn't mean it's fully secure\n"
    "- **rpcbind (port 111)** is a legacy RPC service — consider disabling it if not needed, it's a common attack surface\n"
    "- **status ports** (high-numbered) are typically RPC status services — same recommendation\n\n"
    "**Next steps:** Run a full authenticated scan, check for misconfigurations, and apply least-exposure principle"
    " — close any port that doesn't need to be open."
)

_XAI_ATTACKS = re.compile("MITM_ARP_Kitsune|SSL_Renegotiation_Attack|DDoS_SYN|OS_Fingerprint_Scan|DoH_Malicious_Tunnel")


def _bullets(items: tuple[str, ...]) -> str:
    return "\n".join(f"- {item}" for item in items)


def _describe(question: Question) -> str:
    threat = question.threat
    if threat is None:
        return _ASK_FOR_CONTEXT
    return f"**{threat.name}**\n\n{threat.explanation}\n\n**Key mitigations:**\n{_bullets(threat.mitigations[:4])}"


def _needs_alert(respond: Callable[[Question, AlertLine], str]) -> Callable[[Question], str]:
    def responder(question: Question) -> str:
        return respond(question, question.alert) if question.alert else _describe(question)

    return responder


def _greet(question: Question) -> str:
    return _GREETING


def _explain_xai(question: Question) -> str:
    attack = _XAI_ATTACKS.search(question.text)
    return _XAI.format(attack=attack.group().replace("_", " ") if attack else "this attack")


def _interpret_scan(question: Question) -> str:
    sections = ["This is a **pentest/vulnerability scan result**. Here's what it means:"]
    if "Completed Safe" in question.text or "No Known Vulnerabilities" in question.text:
        sections.append("**Status: ✓ Safe** — no known vulnerabilities found in this scan.")
    ports = re.findall(r"(\d+)/(tcp|udp)\s*(?:open\s+)?\(?([\w-]+)", question.text)
    if ports:
        lines = "\n".join(f"- **Port {port}/{protocol}** ({service})" for port, protocol, service in ports)
        sections.append(f"**Open ports found:**\n{lines}")
    return "\n\n".join([*sections, _PENTEST_NOTES])


def _remediate(question: Question) -> str:
    steps = "\n".join(f"{number}. {step}" for number, step in enumerate(question.mitigations, 1))
    return (
        f"Here's how to remediate **{question.subject or 'this threat'}**:\n\n{steps}\n\n"
        "Start with step 1 — that's the most impactful. Once contained, do a full review."
    )


def _map_to_mitre(question: Question) -> str:
    techniques = question.threat.mitre if question.threat else ("Check MITRE ATT&CK for relevant techniques",)
    return f"**{question.subject or 'This attack'}** maps to these MITRE ATT&CK techniques:\n\n{_bullets(techniques)}"


@_needs_alert
def _assess_impact(question: Question, alert: AlertLine) -> str:
    return (
        f"This is a **{alert.severity.upper()}** severity alert with {alert.confidence} confidence — treat it as urgent.\n\n"
        f"{question.explanation}\n\n"
        f"A successful attack from `{alert.src_ip}` targeting `{alert.dst_ip}` could cause serious damage. "
        "Don't wait on this one."
    )


@_needs_alert
def _identify_source(question: Question, alert: AlertLine) -> str:
    return (
        f"The traffic is coming from **`{alert.src_ip}`** and targeting **`{alert.dst_ip}`**.\n\n"
        "Check AbuseIPDB or your SIEM for other alerts from this IP. "
        "If it's confirmed malicious, block it at the firewall immediately."
    )


@_needs_alert
def _list_next_steps(question: Question, alert: AlertLine) -> str:
    return (
        f"Given this **{alert.severity.upper()}** {alert.attack_type} from `{alert.src_ip}`, here's what to do right now:\n\n"
        f"1. **Block `{alert.src_ip}`** at the firewall\n"
        "2. **Preserve your logs** — don't rotate them, you'll need them for forensics\n"
        f"3. **Check `{alert.dst_ip}`** — make sure it hasn't been compromised\n"
        f"4. **{question.mitigations[0]}**\n"
        "5. **Open an incident ticket** and notify your security team"
    )


@_needs_alert
def _explain_alert(question: Question, alert: AlertLine) -> str:
    if alert.is_benign:
        return (
            f"That log shows **normal/benign traffic** — {alert.confidence} confidence, "
            f"**{alert.severity.upper()}** severity.\n\n"
            f"Traffic from `{alert.src_ip}` → `{alert.dst_ip}` was classified as safe. No action needed."
        )
    indicators = ""
    if question.threat:
        indicators = f" triggered these indicators:\n{_bullets(question.threat.indicators[:3])}"
    return (
        f"That log is a **{alert.attack_type}** ({alert.confidence} confidence) — **{alert.severity.upper()}** severity"
        f" at {to_pkt(alert.timestamp)}.\n\n"
        f"{question.explanation}\n\n"
        f"Traffic from `{alert.src_ip}` → `{alert.dst_ip}`{indicators or ' was flagged.'}\n\n"
        "Ask me *how to remediate*, *what are the next steps*, or *how bad is this* for more."
    )


_RESPONDERS: dict[Intent, Callable[[Question], str]] = {
    Intent.GREETING: _greet,
    Intent.XAI: _explain_xai,
    Intent.PENTEST: _interpret_scan,
    Intent.REMEDIATE: _remediate,
    Intent.MITRE: _map_to_mitre,
    Intent.IMPACT: _assess_impact,
    Intent.SOURCE: _identify_source,
    Intent.NEXT_STEPS: _list_next_steps,
}


def built_in_answer(question: Question) -> str:
    return _RESPONDERS.get(question.intent, _explain_alert)(question)


def recommended_actions(question: Question) -> list[str]:
    if question.intent is Intent.REMEDIATE:
        return list(question.mitigations[:4])
    if question.intent is Intent.NEXT_STEPS:
        return ["Block source IP", "Preserve logs", "Notify security team", "Apply patches"]
    if question.alert and question.alert.severity == ThreatLevel.CRITICAL:
        return ["Isolate source IP", "Review firewall rules", "Update IDS signatures", "Preserve logs"]
    return ["Monitor source IP", "Review firewall rules", "Update IDS signatures"]
