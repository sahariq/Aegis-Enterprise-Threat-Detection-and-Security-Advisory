import re
from dataclasses import dataclass
from enum import Enum
from typing import Optional


class ThreatLevel(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass(frozen=True)
class Threat:
    pattern: str
    name: str
    explanation: str
    indicators: tuple[str, ...]
    mitigations: tuple[str, ...]
    mitre: tuple[str, ...]
    level: ThreatLevel


def classify_threat(text: str) -> Optional[Threat]:
    return next((threat for threat in THREATS if re.search(threat.pattern, text, re.IGNORECASE)), None)


THREATS: tuple[Threat, ...] = (
    Threat(
        pattern=r"ssl_reneg|tls_reneg|renegotiat",
        name="SSL/TLS Renegotiation Attack",
        explanation=(
            "The attacker is exploiting the TLS renegotiation handshake (CVE-2009-3555) to inject "
            "plaintext data into an encrypted HTTPS session, potentially hijacking authenticated sessions."
        ),
        indicators=(
            "unexpected ClientHello mid-session",
            "high TLS handshake rate",
            "SSL_Renegotiation_Attack signature",
        ),
        mitigations=(
            "Disable TLS renegotiation on your server (SSLInsecureRenegotiation off in Apache/Nginx)",
            "Apply RFC 5746 — enable the Secure Renegotiation extension",
            "Upgrade to TLS 1.3, which removes renegotiation entirely",
            "Update OpenSSL/BoringSSL to the latest patched version",
            "Rate-limit TLS handshakes at your load balancer",
        ),
        mitre=(
            "T1557 — Adversary-in-the-Middle",
            "T1040 — Network Sniffing",
        ),
        level=ThreatLevel.CRITICAL,
    ),
    Threat(
        pattern=r"ddos|syn.?flood|udp.?flood|dos",
        name="DDoS / SYN Flood Attack",
        explanation=(
            "The attacker is flooding your server with SYN packets to exhaust TCP connection state, "
            "preventing legitimate users from connecting — a classic volumetric denial-of-service."
        ),
        indicators=(
            "high SYN packet rate",
            "half-open TCP connections",
            "source IP spoofing",
        ),
        mitigations=(
            "Enable SYN cookies on the server (net.ipv4.tcp_syncookies=1 on Linux)",
            "Apply rate limiting at the firewall for SYN packets from the source IP",
            "Use a CDN or DDoS scrubbing service (Cloudflare, AWS Shield)",
            "Configure your router/firewall to drop packets from the offending IP range",
            "Tune TCP backlog queue and connection timeouts",
        ),
        mitre=(
            "T1498 — Network Denial of Service",
            "T1499 — Endpoint Denial of Service",
        ),
        level=ThreatLevel.CRITICAL,
    ),
    Threat(
        pattern=r"ransom|encrypt.*file|decrypt",
        name="Ransomware",
        explanation=(
            "Malware is encrypting files and demanding payment. Immediate isolation is critical to stop lateral spread."
        ),
        indicators=(
            "mass file encryption",
            "ransom note dropped",
            "shadow copy deletion",
            "unusual process spawning",
        ),
        mitigations=(
            "Isolate the affected host from the network immediately",
            "Do NOT pay the ransom — restore from clean backups",
            "Identify patient zero and the initial infection vector",
            "Run endpoint detection to find all affected systems",
            "Restore from offline backups after confirming they are clean",
        ),
        mitre=(
            "T1486 — Data Encrypted for Impact",
            "T1490 — Inhibit System Recovery",
        ),
        level=ThreatLevel.CRITICAL,
    ),
    Threat(
        pattern=r"sql.?inject|sqli",
        name="SQL Injection",
        explanation=(
            "Attacker is injecting SQL commands through user inputs to read, modify, or delete database data."
        ),
        indicators=(
            "SQL error messages in responses",
            "unusual DB query patterns",
            "UNION/SELECT in request params",
        ),
        mitigations=(
            "Use parameterized queries / prepared statements — never concatenate user input into SQL",
            "Deploy a Web Application Firewall (WAF) with SQLi rules",
            "Validate and sanitize all user inputs server-side",
            "Apply least-privilege to DB accounts (no DROP/ALTER for app users)",
            "Review and patch the vulnerable endpoint immediately",
        ),
        mitre=(
            "T1190 — Exploit Public-Facing Application",
            "T1505 — Server Software Component",
        ),
        level=ThreatLevel.HIGH,
    ),
    Threat(
        pattern=r"phish|spear.?phish",
        name="Phishing Attack",
        explanation=(
            "Social engineering attack attempting to steal credentials or deliver malware via deceptive communications."
        ),
        indicators=(
            "suspicious sender domain",
            "urgent credential request",
            "malicious link or attachment",
        ),
        mitigations=(
            "Block the sender domain at the email gateway",
            "Reset credentials for any users who clicked the link",
            "Enable MFA on all accounts immediately",
            "Report the phishing URL to your threat intel feed",
            "Run security awareness training",
        ),
        mitre=(
            "T1566 — Phishing",
            "T1598 — Phishing for Information",
        ),
        level=ThreatLevel.HIGH,
    ),
    Threat(
        pattern=r"brute.?force|cred.*stuff|pass.*spray",
        name="Brute Force / Credential Stuffing",
        explanation=("Attacker is systematically trying username/password combinations to gain unauthorized access."),
        indicators=(
            "repeated failed logins",
            "high auth request rate",
            "logins from unusual geographies",
        ),
        mitigations=(
            "Lock the source IP at the firewall",
            "Enable account lockout after N failed attempts",
            "Enforce MFA on all accounts",
            "Add CAPTCHA to login endpoints",
            "Check if any accounts were successfully compromised and reset them",
        ),
        mitre=("T1110 — Brute Force",),
        level=ThreatLevel.HIGH,
    ),
    Threat(
        pattern=r"port.?scan|nmap|masscan|recon",
        name="Port Scan / Reconnaissance",
        explanation=("Attacker is probing your network to discover open ports and services for further exploitation."),
        indicators=(
            "sequential port probing",
            "SYN packets to many ports",
            "nmap/masscan signatures",
        ),
        mitigations=(
            "Block the scanning IP at the perimeter firewall",
            "Close unnecessary open ports",
            "Enable IDS rules to detect and auto-block scanners",
            "Review what services are exposed and reduce attack surface",
        ),
        mitre=("T1046 — Network Service Discovery",),
        level=ThreatLevel.MEDIUM,
    ),
    Threat(
        pattern=r"mitm|man.in.the.middle|arp.?poison",
        name="Man-in-the-Middle (MITM)",
        explanation=("Attacker is intercepting communications between two parties to eavesdrop or alter data."),
        indicators=(
            "ARP spoofing",
            "certificate mismatch warnings",
            "unexpected gateway change",
        ),
        mitigations=(
            "Enforce HTTPS with HSTS headers",
            "Implement certificate pinning for mobile/API clients",
            "Enable Dynamic ARP Inspection (DAI) on managed switches",
            "Use 802.1X port authentication on the network",
        ),
        mitre=("T1557 — Adversary-in-the-Middle",),
        level=ThreatLevel.HIGH,
    ),
    Threat(
        pattern=r"xss|cross.?site.?script",
        name="Cross-Site Scripting (XSS)",
        explanation=("Attacker is injecting malicious scripts into web pages to steal cookies or hijack sessions."),
        indicators=(
            "script tags in request params",
            "unexpected JS execution",
            "cookie theft attempts",
        ),
        mitigations=(
            "Implement a strict Content Security Policy (CSP) header",
            "Sanitize and encode all user-supplied output",
            "Set HTTPOnly and Secure flags on session cookies",
            "Use a WAF with XSS rules",
        ),
        mitre=("T1059.007 — JavaScript",),
        level=ThreatLevel.HIGH,
    ),
)
