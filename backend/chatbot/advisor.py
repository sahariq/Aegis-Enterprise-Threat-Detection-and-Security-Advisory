# backend/chatbot/advisor.py
"""
Security Advisor — intent-aware, LLM-backed advisory engine.
Falls back gracefully when no LLM is configured.
"""
from typing import List, Dict, Any, Optional
from datetime import datetime
import re
import logging
from enum import Enum

logger = logging.getLogger(__name__)

# ── Models ────────────────────────────────────────────────────────────────────

class ThreatLevel(str, Enum):
    CRITICAL = "critical"
    HIGH     = "high"
    MEDIUM   = "medium"
    LOW      = "low"
    INFO     = "info"

class AdvisoryResponse:
    def __init__(self, answer, confidence, references, recommended_actions,
                 explainability_enabled=True, threat_level=None, mitre_mappings=None):
        self.answer = answer
        self.confidence = confidence
        self.references = references
        self.recommended_actions = recommended_actions
        self.explainability_enabled = explainability_enabled
        self.threat_level = threat_level or ThreatLevel.MEDIUM
        self.mitre_mappings = mitre_mappings or []

class ThreatAnalysis:
    def __init__(self, summary, threat_level, indicators, mitre_techniques,
                 recommendations, confidence):
        self.summary = summary
        self.threat_level = threat_level
        self.indicators = indicators
        self.mitre_techniques = mitre_techniques
        self.recommendations = recommendations
        self.confidence = confidence

class IDSAlert:
    def __init__(self, id, timestamp, source_ip, threat_type, severity, description):
        self.id = id
        self.timestamp = timestamp
        self.source_ip = source_ip
        self.threat_type = threat_type
        self.severity = severity
        self.description = description

class PentestResult:
    def __init__(self, id, target, timestamp, vulnerabilities, recommendations, risk_score):
        self.id = id
        self.target = target
        self.timestamp = timestamp
        self.vulnerabilities = vulnerabilities
        self.recommendations = recommendations
        self.risk_score = risk_score

# ── Optional imports ──────────────────────────────────────────────────────────

try:
    from .threat_intel import ThreatIntelligence
except Exception as e:
    logger.warning(f"ThreatIntelligence import failed: {e}")
    class ThreatIntelligence:
        async def map_to_mitre(self, q): return []
        async def check_ip_reputation(self, ip): return {"ip": ip, "reputation": "unknown"}
        async def get_ip_intelligence(self, ip): return {"ip": ip, "intel": {}}
        def search_mitre_techniques(self, kw): return []

try:
    from .rag_engine import get_rag_engine
except Exception as e:
    logger.warning(f"RAG engine import failed: {e}")
    def get_rag_engine():
        class _Mock:
            async def query(self, q, collections=None, top_k=5):
                class R:
                    answer = f"RAG unavailable: {q}"
                    confidence = 0.0
                    sources = []
                    retrieval_stats = {}
                return R()
        return _Mock()

# ── LLM provider (Ollama / OpenAI / Groq / mock) ─────────────────────────────

import os, aiohttp, asyncio
from pathlib import Path
from zoneinfo import ZoneInfo

PKT = ZoneInfo("Asia/Karachi")

def _fmt_pkt(ts) -> str:
    """Format a timestamp string/datetime in Pakistan Standard Time."""
    try:
        from datetime import datetime as _dt
        if isinstance(ts, str):
            d = _dt.fromisoformat(ts.replace("Z", "+00:00"))
        elif isinstance(ts, _dt):
            d = ts
        else:
            return str(ts)
        if d.tzinfo is None:
            from datetime import timezone
            d = d.replace(tzinfo=timezone.utc)
        return d.astimezone(PKT).strftime("%d %b %Y, %I:%M:%S %p PKT")
    except Exception:
        return str(ts)

# Load chatbot-specific .env so GEMINI_API_KEY etc. are available
try:
    from dotenv import load_dotenv
    _env_path = Path(__file__).parent / ".env"
    if _env_path.exists():
        load_dotenv(_env_path, override=False)  # override=False: don't clobber already-set vars
except Exception:
    pass

async def _call_ollama(prompt: str) -> str:
    base = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
    model = os.getenv("OLLAMA_MODEL", "llama2")
    try:
        async with aiohttp.ClientSession() as s:
            async with s.post(f"{base}/api/generate",
                              json={"model": model, "prompt": prompt, "stream": False},
                              timeout=aiohttp.ClientTimeout(total=60)) as r:
                r.raise_for_status()
                data = await r.json()
                return data.get("response", "").strip()
    except Exception as e:
        raise RuntimeError(f"Ollama error: {e}")

async def _call_openai(prompt: str) -> str:
    import json as _json
    key = os.getenv("OPENAI_API_KEY", "")
    if not key:
        raise RuntimeError("No OPENAI_API_KEY")
    headers = {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}
    body = {"model": "gpt-3.5-turbo", "messages": [{"role": "user", "content": prompt}], "max_tokens": 2048}
    async with aiohttp.ClientSession() as s:
        async with s.post("https://api.openai.com/v1/chat/completions",
                          headers=headers, json=body,
                          timeout=aiohttp.ClientTimeout(total=30)) as r:
            r.raise_for_status()
            data = await r.json()
            return data["choices"][0]["message"]["content"].strip()

async def _call_groq(prompt: str) -> str:
    key = os.getenv("GROQ_API_KEY", "")
    if not key:
        raise RuntimeError("No GROQ_API_KEY")
    headers = {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}
    body = {"model": "llama3-8b-8192", "messages": [{"role": "user", "content": prompt}], "max_tokens": 2048}
    async with aiohttp.ClientSession() as s:
        async with s.post("https://api.groq.com/openai/v1/chat/completions",
                          headers=headers, json=body,
                          timeout=aiohttp.ClientTimeout(total=20)) as r:
            r.raise_for_status()
            data = await r.json()
            return data["choices"][0]["message"]["content"].strip()

async def _call_gemini(prompt: str) -> str:
    key = os.getenv("GEMINI_API_KEY", "")
    if not key:
        raise RuntimeError("No GEMINI_API_KEY")
    model = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
    # Strip leading 'models/' if present, then re-add for the URL path
    model = model.replace("models/", "")
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
    headers = {"Content-Type": "application/json"}
    body = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {"maxOutputTokens": 2048, "temperature": 0.3}
    }
    async with aiohttp.ClientSession() as s:
        async with s.post(f"{url}?key={key}", headers=headers, json=body,
                          timeout=aiohttp.ClientTimeout(total=30)) as r:
            r.raise_for_status()
            data = await r.json()
            return data["candidates"][0]["content"]["parts"][0]["text"].strip()

async def call_llm(prompt: str) -> Optional[str]:
    """Try configured LLM provider, fall back through alternatives. Returns None if all fail."""
    provider = os.getenv("LLM_PROVIDER", "ollama").lower()

    order = {
        "gemini": [_call_gemini, _call_groq, _call_openai, _call_ollama],
        "groq":   [_call_groq, _call_gemini, _call_openai, _call_ollama],
        "openai": [_call_openai, _call_gemini, _call_groq, _call_ollama],
        "ollama": [_call_ollama, _call_gemini, _call_groq],
    }
    attempts = order.get(provider, [_call_gemini, _call_groq, _call_openai, _call_ollama])

    for fn in attempts:
        for retry in range(2):  # retry once on rate limit
            try:
                return await fn(prompt)
            except aiohttp.ClientResponseError as e:
                if e.status == 429:
                    wait = 4 * (retry + 1)
                    logger.warning(f"{fn.__name__} rate limited, retrying in {wait}s...")
                    await asyncio.sleep(wait)
                    continue
                logger.debug(f"LLM {fn.__name__} failed ({e.status}): {e}")
                break
            except Exception as e:
                logger.debug(f"LLM {fn.__name__} failed: {e}")
                break
    return None

# ── Knowledge base ────────────────────────────────────────────────────────────

THREAT_KB: Dict[str, Dict] = {
    "tls_renegotiation": {
        "display": "SSL/TLS Renegotiation Attack",
        "explain": (
            "The attacker is exploiting the TLS renegotiation handshake (CVE-2009-3555) to inject "
            "plaintext data into an encrypted HTTPS session, potentially hijacking authenticated sessions."
        ),
        "indicators": ["unexpected ClientHello mid-session", "high TLS handshake rate", "SSL_Renegotiation_Attack signature"],
        "mitigation": [
            "Disable TLS renegotiation on your server (SSLInsecureRenegotiation off in Apache/Nginx)",
            "Apply RFC 5746 — enable the Secure Renegotiation extension",
            "Upgrade to TLS 1.3, which removes renegotiation entirely",
            "Update OpenSSL/BoringSSL to the latest patched version",
            "Rate-limit TLS handshakes at your load balancer",
        ],
        "mitre": ["T1557 — Adversary-in-the-Middle", "T1040 — Network Sniffing"],
        "severity_default": ThreatLevel.CRITICAL,
    },
    "ddos": {
        "display": "DDoS / SYN Flood Attack",
        "explain": (
            "The attacker is flooding your server with SYN packets to exhaust TCP connection state, "
            "preventing legitimate users from connecting — a classic volumetric denial-of-service."
        ),
        "indicators": ["high SYN packet rate", "half-open TCP connections", "source IP spoofing"],
        "mitigation": [
            "Enable SYN cookies on the server (net.ipv4.tcp_syncookies=1 on Linux)",
            "Apply rate limiting at the firewall for SYN packets from the source IP",
            "Use a CDN or DDoS scrubbing service (Cloudflare, AWS Shield)",
            "Configure your router/firewall to drop packets from the offending IP range",
            "Tune TCP backlog queue and connection timeouts",
        ],
        "mitre": ["T1498 — Network Denial of Service", "T1499 — Endpoint Denial of Service"],
        "severity_default": ThreatLevel.CRITICAL,
    },
    "ransomware": {
        "display": "Ransomware",
        "explain": "Malware is encrypting files and demanding payment. Immediate isolation is critical to stop lateral spread.",
        "indicators": ["mass file encryption", "ransom note dropped", "shadow copy deletion", "unusual process spawning"],
        "mitigation": [
            "Isolate the affected host from the network immediately",
            "Do NOT pay the ransom — restore from clean backups",
            "Identify patient zero and the initial infection vector",
            "Run endpoint detection to find all affected systems",
            "Restore from offline backups after confirming they are clean",
        ],
        "mitre": ["T1486 — Data Encrypted for Impact", "T1490 — Inhibit System Recovery"],
        "severity_default": ThreatLevel.CRITICAL,
    },
    "sql_injection": {
        "display": "SQL Injection",
        "explain": "Attacker is injecting SQL commands through user inputs to read, modify, or delete database data.",
        "indicators": ["SQL error messages in responses", "unusual DB query patterns", "UNION/SELECT in request params"],
        "mitigation": [
            "Use parameterized queries / prepared statements — never concatenate user input into SQL",
            "Deploy a Web Application Firewall (WAF) with SQLi rules",
            "Validate and sanitize all user inputs server-side",
            "Apply least-privilege to DB accounts (no DROP/ALTER for app users)",
            "Review and patch the vulnerable endpoint immediately",
        ],
        "mitre": ["T1190 — Exploit Public-Facing Application", "T1505 — Server Software Component"],
        "severity_default": ThreatLevel.HIGH,
    },
    "phishing": {
        "display": "Phishing Attack",
        "explain": "Social engineering attack attempting to steal credentials or deliver malware via deceptive communications.",
        "indicators": ["suspicious sender domain", "urgent credential request", "malicious link or attachment"],
        "mitigation": [
            "Block the sender domain at the email gateway",
            "Reset credentials for any users who clicked the link",
            "Enable MFA on all accounts immediately",
            "Report the phishing URL to your threat intel feed",
            "Run security awareness training",
        ],
        "mitre": ["T1566 — Phishing", "T1598 — Phishing for Information"],
        "severity_default": ThreatLevel.HIGH,
    },
    "brute_force": {
        "display": "Brute Force / Credential Stuffing",
        "explain": "Attacker is systematically trying username/password combinations to gain unauthorized access.",
        "indicators": ["repeated failed logins", "high auth request rate", "logins from unusual geographies"],
        "mitigation": [
            "Lock the source IP at the firewall",
            "Enable account lockout after N failed attempts",
            "Enforce MFA on all accounts",
            "Add CAPTCHA to login endpoints",
            "Check if any accounts were successfully compromised and reset them",
        ],
        "mitre": ["T1110 — Brute Force"],
        "severity_default": ThreatLevel.HIGH,
    },
    "port_scan": {
        "display": "Port Scan / Reconnaissance",
        "explain": "Attacker is probing your network to discover open ports and services for further exploitation.",
        "indicators": ["sequential port probing", "SYN packets to many ports", "nmap/masscan signatures"],
        "mitigation": [
            "Block the scanning IP at the perimeter firewall",
            "Close unnecessary open ports",
            "Enable IDS rules to detect and auto-block scanners",
            "Review what services are exposed and reduce attack surface",
        ],
        "mitre": ["T1046 — Network Service Discovery"],
        "severity_default": ThreatLevel.MEDIUM,
    },
    "mitm": {
        "display": "Man-in-the-Middle (MITM)",
        "explain": "Attacker is intercepting communications between two parties to eavesdrop or alter data.",
        "indicators": ["ARP spoofing", "certificate mismatch warnings", "unexpected gateway change"],
        "mitigation": [
            "Enforce HTTPS with HSTS headers",
            "Implement certificate pinning for mobile/API clients",
            "Enable Dynamic ARP Inspection (DAI) on managed switches",
            "Use 802.1X port authentication on the network",
        ],
        "mitre": ["T1557 — Adversary-in-the-Middle"],
        "severity_default": ThreatLevel.HIGH,
    },
    "xss": {
        "display": "Cross-Site Scripting (XSS)",
        "explain": "Attacker is injecting malicious scripts into web pages to steal cookies or hijack sessions.",
        "indicators": ["script tags in request params", "unexpected JS execution", "cookie theft attempts"],
        "mitigation": [
            "Implement a strict Content Security Policy (CSP) header",
            "Sanitize and encode all user-supplied output",
            "Set HTTPOnly and Secure flags on session cookies",
            "Use a WAF with XSS rules",
        ],
        "mitre": ["T1059.007 — JavaScript"],
        "severity_default": ThreatLevel.HIGH,
    },
}

# ── SecurityAdvisor ───────────────────────────────────────────────────────────

class SecurityAdvisor:
    """Intent-aware security advisor with LLM backend and rule-based fallback."""

    SYSTEM_PROMPT = """You are Aegis Security Assistant — a concise, expert cybersecurity advisor.
You speak naturally, like a knowledgeable colleague, not a formal report generator.
Keep answers focused and practical. Use markdown sparingly — only bold key terms.
When given an IDS alert log, extract the attack type, source/destination IPs, severity and confidence,
then explain what it means and what to do. Adapt your answer to what the user is actually asking.
All times are in Pakistan Standard Time (PKT, UTC+5). Always display times in PKT.
IMPORTANT: Never invent or assume IP addresses, hostnames, or alert details that were not explicitly provided.
If no alert data is given, answer the question generally without making up specific network details."""

    def __init__(self):
        self.threat_intel = ThreatIntelligence()
        self.rag_engine = get_rag_engine()
        logger.info("SecurityAdvisor initialized")

    # ── Alert parser ──────────────────────────────────────────────────────────

    def _parse_alert(self, text: str) -> Dict:
        """Extract structured fields from an IDS alert log line.
        Handles both time-only (6:14:32 AM) and ISO datetime (2026-03-31T18:29:26) formats."""
        # Pattern handles: ISO datetime OR time-only, then tab/space separated fields
        pattern = (
            r'(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[\d.]*|\d+:\d+:\d+\s*(?:AM|PM)?)'  # timestamp
            r'[\t ]+'
            r'([\d\.]+:\d+)'                  # src ip:port
            r'[\t ]+'
            r'([\d\.]+:\d+)'                  # dst ip:port
            r'[\t ]+'
            r'(\w+)'                           # protocol
            r'[\t ]+'
            r'(\S+)'                           # attack_type
            r'[\t ]+'
            r'(critical|high|medium|low|info)' # severity
            r'[\t ]+'
            r'([\d\.]+%)'                      # confidence
            r'[\t ]+'
            r'(ATTACK|BENIGN)'                 # label
        )
        m = re.search(pattern, text, re.IGNORECASE)
        if m:
            return {
                "timestamp":   m.group(1).strip(),
                "src_ip":      m.group(2),
                "dst_ip":      m.group(3),
                "protocol":    m.group(4),
                "attack_type": m.group(5),
                "severity":    m.group(6).lower(),
                "confidence":  m.group(7),
                "label":       m.group(8),
            }
        return {}

    # ── Threat type classifier ────────────────────────────────────────────────

    def _classify(self, text: str) -> str:
        t = text.lower()
        if re.search(r'ssl_reneg|tls_reneg|renegotiat', t): return "tls_renegotiation"
        if re.search(r'ddos|syn.?flood|udp.?flood|dos', t): return "ddos"
        if re.search(r'ransom|encrypt.*file|decrypt', t):   return "ransomware"
        if re.search(r'sql.?inject|sqli',             t):   return "sql_injection"
        if re.search(r'phish|spear.?phish',           t):   return "phishing"
        if re.search(r'brute.?force|cred.*stuff|pass.*spray', t): return "brute_force"
        if re.search(r'port.?scan|nmap|masscan|recon', t):  return "port_scan"
        if re.search(r'mitm|man.in.the.middle|arp.?poison', t): return "mitm"
        if re.search(r'xss|cross.?site.?script',      t):   return "xss"
        return "general"

    # ── Intent detector (fuzzy — handles typos) ───────────────────────────────

    def _intent(self, text: str) -> str:
        t = text.lower().strip()
        # greetings / small talk
        if re.search(r'^(hi|hello|hey|howdy|greetings|good\s*(morning|afternoon|evening|day)|sup|what.?s up|how are you)', t):
            return "greeting"
        # remediation
        if re.search(r'remedi|mitigat|how.{0,10}fix|how.{0,10}stop|how.{0,10}prevent|patch|resolve|fix', t):
            return "remediate"
        # severity / impact
        if re.search(r'sever|how.{0,10}bad|impact|risk|danger|serious|critical|urgent', t):
            return "impact"
        # next steps
        if re.search(r'next.?step|what.{0,10}do|what.{0,10}should|action|recommend|now what', t):
            return "next_steps"
        # source / attacker
        if re.search(r'who|source|attacker|where.{0,10}from|origin|which ip', t):
            return "source"
        # MITRE
        if re.search(r'mitre|att.?ck|technique|tactic|ttp', t):
            return "mitre"
        # explain / what is
        if re.search(r'explain|what.{0,10}(is|was|does|mean|about|log|alert|tell)', t):
            return "explain"
        # pentest / scan results — check before raw alert (pentest output has tabs too)
        if re.search(r'scan|pentest|vulnerab|cve|nmap|nessus|openvas|rpcbind|No Known Vuln|Completed Safe|Scan Results Detail', t):
            return "pentest"
        # raw alert pasted in
        if '\t' in text or re.search(r'\d+\.\d+\.\d+\.\d+:\d+', text):
            return "full_analysis"
        # general cyber question
        return "general"

    # ── LLM-powered response ──────────────────────────────────────────────────

    async def _llm_response(self, user_query: str, alert: Dict, threat_type: str, intent: str, is_xai_paste: bool = False) -> Optional[str]:
        """Ask the LLM for a natural response. Returns None if LLM unavailable."""
        kb = THREAT_KB.get(threat_type, {})
        alert_ctx = ""
        if alert:
            alert_ctx = (
                f"Alert: {alert.get('attack_type')} | "
                f"From: {alert.get('src_ip')} → {alert.get('dst_ip')} | "
                f"Severity: {alert.get('severity','').upper()} | "
                f"Confidence: {alert.get('confidence')} | "
                f"Protocol: {alert.get('protocol')} | "
                f"Time: {alert.get('timestamp')}"
            )
        kb_ctx = ""
        if kb:
            kb_ctx = (
                f"Attack explanation: {kb.get('explain','')}\n"
                f"Mitigation steps: {'; '.join(kb.get('mitigation', []))}\n"
                f"MITRE techniques: {', '.join(kb.get('mitre', []))}"
            )

        if is_xai_paste:
            extra = (
                "The user has pasted output from the XAI Inspector panel which shows SHAP feature contributions. "
                "Explain in plain English what the features mean, why the model flagged this traffic, "
                "and what the analyst should do. Be conversational and practical."
            )
        elif intent == "pentest":
            extra = (
                "The user has pasted a pentest/vulnerability scan result. "
                "Interpret it clearly: what was scanned, what was found, what the open ports/services mean, "
                "whether it's safe, and what the analyst should do next. Be specific and practical."
            )
        else:
            extra = f"Respond naturally and concisely. Focus on what the user is asking ({intent}). Do not repeat the full alert details unless asked. No lengthy headers."

        prompt = (
            f"{self.SYSTEM_PROMPT}\n\n"
            + (f"Alert context:\n{alert_ctx}\n\n" if alert_ctx else "No specific alert provided — answer generally.\n\n")
            + (f"Knowledge base:\n{kb_ctx}\n\n" if kb_ctx else "")
            + f"User asked: {user_query}\n\n"
            + extra
        )
        return await call_llm(prompt)

    # ── Rule-based fallback responses ─────────────────────────────────────────

    def _explain_xai(self, text: str) -> str:
        """Fallback explanation for XAI Inspector output pasted into chat."""
        # Extract attack type if present
        attack_match = re.search(r'(MITM_ARP_Kitsune|SSL_Renegotiation_Attack|DDoS_SYN|OS_Fingerprint_Scan|DoH_Malicious_Tunnel)', text)
        attack = attack_match.group(1).replace('_', ' ') if attack_match else "this attack"
        return (
            f"The XAI Inspector is showing you **why the model flagged this as {attack}**.\n\n"
            f"Each feature card shows a network traffic characteristic and its SHAP value — how much it pushed the model's decision:\n\n"
            f"- **Red / positive values** → pushed toward ATTACK (suspicious behaviour)\n"
            f"- **Green / negative values** → pushed toward BENIGN (normal behaviour)\n\n"
            f"**Packet Rate** being high means traffic is arriving faster than normal — typical of automated attacks.\n"
            f"**Flow Duration** being very short means the connection was brief and machine-like, not human browsing.\n\n"
            f"The combination of these features gave the model high confidence this is malicious. "
            f"Ask me 'how to remediate' or 'what are the next steps' for specific guidance."
        )

    def _fallback_response(self, intent: str, threat_type: str, alert: Dict, query: str) -> str:
        kb = THREAT_KB.get(threat_type, {})
        name    = alert.get("attack_type", kb.get("display", threat_type.replace("_"," ").title())) if alert else kb.get("display", "")
        src     = alert.get("src_ip", "unknown source") if alert else "unknown source"
        dst     = alert.get("dst_ip", "unknown destination") if alert else "unknown destination"
        conf    = alert.get("confidence", "") if alert else ""
        sev     = alert.get("severity", "").upper() if alert else ""
        explain = kb.get("explain", "A security threat was detected.")
        steps   = kb.get("mitigation", ["Apply vendor patches", "Update firewall rules", "Review IDS signatures"])
        mitre   = kb.get("mitre", [])
        indics  = kb.get("indicators", [])

        if intent == "greeting":
            return "Hey! I'm Aegis Security Assistant. I can help you with threat analysis, IDS alerts, pentest results, remediation steps, MITRE ATT&CK mappings, and general cybersecurity questions. What can I help you with?"

        if intent == "pentest":
            # Extract port/service info from the query
            ports = re.findall(r'(\d+)/(\w+)\s*(\w+)', query)
            port_lines = "\n".join(f"- **Port {p}/{proto}** ({svc}): {status}" for p, proto, svc, *rest in [(*m, '') for m in ports]) if ports else ""
            safe = "Completed Safe" in query or "No Known Vulnerabilities" in query
            return (
                f"This is a **pentest/vulnerability scan result**. Here's what it means:\n\n"
                + (f"**Status: ✓ Safe** — no known vulnerabilities found in this scan.\n\n" if safe else "")
                + (f"**Open ports found:**\n{port_lines}\n\n" if port_lines else "")
                + f"**What to know:**\n"
                f"- **'No Known Vulnerabilities'** means no public CVEs match this service version — but it doesn't mean it's fully secure\n"
                f"- **rpcbind (port 111)** is a legacy RPC service — consider disabling it if not needed, it's a common attack surface\n"
                f"- **status ports** (high-numbered) are typically RPC status services — same recommendation\n\n"
                f"**Next steps:** Run a full authenticated scan, check for misconfigurations, and apply least-exposure principle — close any port that doesn't need to be open."
            )

        if intent == "general" and not alert:
            if threat_type != "general":
                kb_entry = THREAT_KB.get(threat_type, {})
                return (
                    f"**{kb_entry.get('display', threat_type.replace('_',' ').title())}**\n\n"
                    f"{kb_entry.get('explain', '')}\n\n"
                    f"**Key mitigations:**\n" + "\n".join(f"- {s}" for s in kb_entry.get('mitigation', [])[:4])
                )
            return (
                f"I can help with that. Could you give me a bit more context?\n\n"
                f"- Paste an IDS alert log for specific analysis\n"
                f"- Ask about a specific attack type (DDoS, phishing, SQL injection, etc.)\n"
                f"- Ask for remediation steps, MITRE mappings, or incident response guidance"
            )

        if intent == "remediate":
            numbered = "\n".join(f"{i+1}. {s}" for i, s in enumerate(steps))
            return (
                f"Here's how to remediate **{name or 'this threat'}**:\n\n"
                f"{numbered}\n\n"
                f"Start with step 1 — that's the most impactful. Once contained, do a full review."
            )

        if intent == "impact":
            conf_str = f" with {conf} confidence" if conf else ""
            return (
                f"This is a **{sev or 'CRITICAL'}** severity alert{conf_str} — treat it as urgent.\n\n"
                f"{explain}\n\n"
                f"A successful attack from `{src}` targeting `{dst}` could cause serious damage. Don't wait on this one."
            )

        if intent == "source":
            return (
                f"The traffic is coming from **`{src}`** and targeting **`{dst}`**.\n\n"
                f"Check AbuseIPDB or your SIEM for other alerts from this IP. "
                f"If it's confirmed malicious, block it at the firewall immediately."
            )

        if intent == "mitre":
            mitre_list = "\n".join(f"- {t}" for t in mitre) if mitre else "- Check MITRE ATT&CK for relevant techniques"
            return f"**{name or 'This attack'}** maps to these MITRE ATT&CK techniques:\n\n{mitre_list}"

        if intent == "next_steps":
            first_step = steps[0] if steps else "apply patches"
            return (
                f"Given this **{sev or 'CRITICAL'}** {name or 'alert'} from `{src}`, here's what to do right now:\n\n"
                f"1. **Block `{src}`** at the firewall\n"
                f"2. **Preserve your logs** — don't rotate them, you'll need them for forensics\n"
                f"3. **Check `{dst}`** — make sure it hasn't been compromised\n"
                f"4. **{first_step.capitalize()}**\n"
                f"5. **Open an incident ticket** and notify your security team"
            )

        # explain / full_analysis / default with alert
        if alert:
            # Benign traffic — no threat to explain
            if alert.get("label", "").upper() == "BENIGN" or alert.get("attack_type", "").lower() in ("benign", "nondoh", "benign-doh"):
                return (
                    f"That log shows **normal/benign traffic** — {alert.get('confidence', '')} confidence, **{sev or 'LOW'}** severity.\n\n"
                    f"Traffic from `{src}` → `{dst}` was classified as safe. No action needed."
                )
            indic_list = "\n".join(f"- {i}" for i in indics[:3])
            conf_str = f" ({conf} confidence)" if conf else ""
            ts_display = _fmt_pkt(alert.get("timestamp", "")) if alert.get("timestamp") else ""
            ts_str = f" at {ts_display}" if ts_display else ""
            return (
                f"That log is a **{name}**{conf_str} — **{sev or 'CRITICAL'}** severity{ts_str}.\n\n"
                f"{explain}\n\n"
                f"Traffic from `{src}` → `{dst}` triggered these indicators:\n{indic_list}\n\n"
                f"Ask me *how to remediate*, *what are the next steps*, or *how bad is this* for more."
            )

        # Truly unknown
        return (
            f"I'm Aegis Security Assistant. I can help you with:\n\n"
            f"- **IDS alert analysis** — paste an alert log and I'll explain it\n"
            f"- **Threat remediation** — ask 'how to fix DDoS' or 'remediate SSL renegotiation'\n"
            f"- **Pentest results** — paste scan output for interpretation\n"
            f"- **MITRE ATT&CK** — ask about specific techniques or tactics\n"
            f"- **General security questions** — anything cybersecurity related\n\n"
            f"What would you like to know?"
        )

    # ── Main entry point ──────────────────────────────────────────────────────

    async def analyze_threat(self, query: str, context: Dict[str, Any] = None) -> AdvisoryResponse:
        # Separate history from follow-up
        if "FOLLOW-UP:" in query:
            history_part, display_query = query.split("FOLLOW-UP:", 1)
            display_query = display_query.strip()
        else:
            history_part, display_query = "", query

        # Parse alert from current message or history
        alert = self._parse_alert(display_query) or self._parse_alert(history_part)

        # Classify threat type
        raw_type = alert.get("attack_type", display_query)
        threat_type = self._classify(raw_type)
        kb = THREAT_KB.get(threat_type, {})

        # Detect intent (fuzzy — handles typos)
        intent = self._intent(display_query)

        # If "explain" with no alert and no specific threat, treat as general question
        if intent == "explain" and not alert and threat_type == "general":
            intent = "general"

        # Detect XAI Inspector output pasted into chat
        is_xai_paste = bool(re.search(r'XAI Inspector|feature contributions|pushed toward ATTACK|SHAP|Packet Rate|Flow Duration', display_query, re.IGNORECASE))

        # Try LLM first, fall back to rule-based
        answer = await self._llm_response(display_query, alert, threat_type, intent, is_xai_paste=is_xai_paste)
        if not answer:
            if is_xai_paste:
                answer = self._explain_xai(display_query)
            else:
                answer = self._fallback_response(intent, threat_type, alert, display_query)

        # Threat level
        threat_level = kb.get("severity_default", ThreatLevel.MEDIUM)
        if alert.get("severity") == "critical":
            threat_level = ThreatLevel.CRITICAL

        # Actions
        steps = kb.get("mitigation", ["Review security configuration", "Update IDS rules"])
        if intent == "remediate":
            actions = steps[:4]
        elif intent == "next_steps":
            actions = ["Block source IP", "Preserve logs", "Notify security team", "Apply patches"]
        else:
            actions = (["Isolate source IP", "Review firewall rules", "Update IDS signatures", "Preserve logs"]
                       if alert.get("severity") == "critical"
                       else ["Monitor source IP", "Review firewall rules", "Update IDS signatures"])

        return AdvisoryResponse(
            answer=answer,
            confidence=0.95 if alert else 0.75,
            references=["MITRE ATT&CK", "NIST CSF", "RFC 5746", "OWASP"],
            recommended_actions=actions,
            threat_level=threat_level,
            mitre_mappings=[],
            explainability_enabled=True,
        )

    # ── IDS / Pentest analysis (kept for integration endpoints) ───────────────

    async def analyze_ids_alerts(self, alerts: List[Any]) -> ThreatAnalysis:
        if not alerts:
            return ThreatAnalysis("No recent IDS alerts.", ThreatLevel.INFO, [], [], ["Continue monitoring"], 1.0)
        try:
            processed = []
            for a in alerts:
                if isinstance(a, dict):
                    processed.append(IDSAlert(
                        id=a.get("id","?"), timestamp=a.get("timestamp", datetime.utcnow()),
                        source_ip=a.get("source_ip"), threat_type=a.get("threat_type","unknown"),
                        severity=ThreatLevel(a.get("severity","low")), description=a.get("description","")
                    ))
                else:
                    processed.append(a)
            sevs = [a.severity for a in processed]
            overall = (ThreatLevel.CRITICAL if ThreatLevel.CRITICAL in sevs else
                       ThreatLevel.HIGH     if ThreatLevel.HIGH     in sevs else
                       ThreatLevel.MEDIUM   if ThreatLevel.MEDIUM   in sevs else ThreatLevel.LOW)
            types = list({a.threat_type for a in processed})
            summary = (f"**{len(processed)} alerts** | Types: {', '.join(types[:5])} | "
                       f"Overall: **{overall.value.upper()}**\n\n" +
                       "\n".join(f"- {a.threat_type} ({a.severity.value}) from {a.source_ip or 'unknown'}"
                                 for a in processed[:5]))
            return ThreatAnalysis(summary, overall,
                                  [a.description for a in processed[:5]], [],
                                  ["Review firewall rules","Update IDS signatures","Conduct threat hunting"], 0.8)
        except Exception as e:
            logger.error(f"IDS analysis failed: {e}")
            return ThreatAnalysis(f"Error: {e}", ThreatLevel.MEDIUM, [], [], ["Check IDS integration"], 0.3)

    async def analyze_pentest_results(self, results: List[Any]) -> ThreatAnalysis:
        if not results:
            return ThreatAnalysis("No pentest results.", ThreatLevel.INFO, [], [], ["Schedule regular pentests"], 1.0)
        try:
            processed = []
            for r in results:
                if isinstance(r, dict):
                    processed.append(PentestResult(
                        id=r.get("id","?"), target=r.get("target","?"),
                        timestamp=r.get("timestamp", datetime.utcnow()),
                        vulnerabilities=r.get("vulnerabilities",[]),
                        recommendations=r.get("recommendations",[]),
                        risk_score=r.get("risk_score", 5.0)
                    ))
                else:
                    processed.append(r)
            avg = sum(r.risk_score for r in processed) / len(processed)
            level = (ThreatLevel.CRITICAL if avg >= 8 else ThreatLevel.HIGH if avg >= 6
                     else ThreatLevel.MEDIUM if avg >= 4 else ThreatLevel.LOW)
            total = sum(len(r.vulnerabilities) for r in processed)
            summary = f"**{len(processed)} tests** | **{total} vulns** | Avg risk: **{avg:.1f}/10** | Level: **{level.value.upper()}**"
            return ThreatAnalysis(summary, level,
                                  [f"{r.target}: {len(r.vulnerabilities)} vulns" for r in processed[:5]], [],
                                  ["Prioritize critical vulns","Apply patches","Update firewall rules"], 0.9)
        except Exception as e:
            logger.error(f"Pentest analysis failed: {e}")
            return ThreatAnalysis(f"Error: {e}", ThreatLevel.MEDIUM, [], [], ["Check pentest integration"], 0.3)

    async def provide_policy_advice(self, query: str, context: Dict[str, Any] = None) -> AdvisoryResponse:
        answer = await self._llm_response(query, {}, "general", "explain") or (
            f"For **{query}**, key policy areas to address:\n\n"
            "1. Access control — least privilege + MFA\n"
            "2. Incident response — defined roles and runbooks\n"
            "3. Data protection — encryption at rest and in transit\n"
            "4. Compliance alignment — NIST CSF / ISO 27001\n"
            "5. Continuous monitoring and regular audits"
        )
        return AdvisoryResponse(answer, 0.9, ["NIST SP 800-53","ISO 27001","CIS Controls"],
                                ["Draft policy","Risk assessment","Implement monitoring","Schedule reviews"],
                                threat_level=ThreatLevel.INFO)

    async def general_advice(self, query: str) -> AdvisoryResponse:
        return await self.analyze_threat(query)

    async def generate_security_report(self, session: Any) -> Dict[str, Any]:
        return {
            "title": f"Aegis Advisory Report — Session {getattr(session,'id','?')}",
            "generated_at": datetime.utcnow().isoformat(),
            "message_count": len(getattr(session, "messages", [])),
            "recommendations": ["Implement security controls","Schedule assessments","Continuous monitoring"],
        }
