"""Fill the chatbot knowledge base.

The starter notes are added automatically when the knowledge base is empty. To also
add the MITRE ATT&CK techniques (downloaded from GitHub):

    python -m backend.chatbot.ingest
"""

import asyncio

from .config import KNOWLEDGE_DIR
from .document_loader import DocumentLoader, MITREAttackLoader

STARTER_DOCUMENTS = [
    {
        "source": "OWASP SQL Injection Guide",
        "content": """
SQL Injection (SQLi) is a code injection technique used to attack data-driven applications.
Prevention methods:
1. Use parameterized queries/prepared statements
2. Implement input validation and sanitization
3. Use stored procedures
4. Escape special characters
5. Apply least privilege principles to database accounts
6. Use Web Application Firewalls (WAF)
7. Regular security testing and code reviews
""",
    },
    {
        "source": "OWASP XSS Prevention",
        "content": """
Cross-Site Scripting (XSS) allows attackers to inject malicious scripts into web pages.
Prevention techniques:
1. Input validation and output encoding
2. Use Content Security Policy (CSP) headers
3. Escape user input before rendering
4. Implement XSS protection mechanisms
5. Use HTTP-only cookies
6. Regular security testing
""",
    },
    {
        "source": "NIST Incident Response Guide",
        "content": """
Incident Response Steps (NIST 800-61):
1. Preparation: Establish incident response plan and team
2. Detection & Analysis: Identify and validate security incidents
3. Containment, Eradication & Recovery: Stop the attack, remove threats, restore systems
4. Post-Incident Activity: Document lessons learned, improve security
""",
    },
    {
        "source": "SANS Security Policy Templates",
        "content": """
Security Policy Templates should include:
1. Acceptable Use Policy
2. Access Control Policy
3. Incident Response Policy
4. Data Classification Policy
5. Password Policy
6. Remote Access Policy
7. Vendor Security Policy
8. Business Continuity Plan
""",
    },
    {
        "source": "sample_sql_injection",
        "content": "SQL Injection is a code injection technique that might destroy your database. Reference: MITRE ATT&CK T1190.",
        "metadata": {"type": "vulnerability", "severity": "critical"},
    },
    {
        "source": "sample_xss",
        "content": "Cross-Site Scripting (XSS) allows attackers to inject client-side scripts. Reference: MITRE ATT&CK T1059.",
        "metadata": {"type": "vulnerability", "severity": "high"},
    },
    {
        "source": "sample_ransomware",
        "content": "Ransomware is a type of malware that encrypts files. Reference: MITRE ATT&CK T1486.",
        "metadata": {"type": "threat", "severity": "critical"},
    },
    {
        "source": "sample_ddos",
        "content": "DDoS attacks overwhelm services with traffic. Reference: MITRE ATT&CK T1499.",
        "metadata": {"type": "threat", "severity": "high"},
    },
    {
        "source": "sample_phishing",
        "content": "Phishing is a social engineering attack to steal credentials. Reference: MITRE ATT&CK T1566.",
        "metadata": {"type": "threat", "severity": "high"},
    },
]


def add_starter_documents(kb) -> dict:
    documents = STARTER_DOCUMENTS + DocumentLoader.load_directory(KNOWLEDGE_DIR)
    return kb.add_documents_batch(documents, collection="security")


async def add_mitre_attack(kb) -> dict:
    data = await MITREAttackLoader.download_mitre_attack()
    return kb.add_documents_batch(MITREAttackLoader.parse_techniques(data), collection="mitre")


async def main():
    from .knowledge_base import get_knowledge_base

    kb = get_knowledge_base()
    add_starter_documents(kb)
    print("Adding MITRE ATT&CK, this takes a few minutes...")
    await add_mitre_attack(kb)
    for name, info in kb.get_collection_stats().items():
        print(f"{name}: {info['document_count']} documents")


if __name__ == "__main__":
    asyncio.run(main())
