# ingest_knowledge.py
import asyncio
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(__file__))))

from backend.chatbot.knowledge_base import get_knowledge_base

# Sample security documents
security_docs = [
    {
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
        "source": "OWASP SQL Injection Guide",
        "collection": "security"
    },
    {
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
        "source": "OWASP XSS Prevention",
        "collection": "security"
    },
    {
        "content": """
        Incident Response Steps (NIST 800-61):
        1. Preparation: Establish incident response plan and team
        2. Detection & Analysis: Identify and validate security incidents
        3. Containment, Eradication & Recovery: Stop the attack, remove threats, restore systems
        4. Post-Incident Activity: Document lessons learned, improve security
        """,
        "source": "NIST Incident Response Guide",
        "collection": "security"
    },
    {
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
        "source": "SANS Security Policy Templates",
        "collection": "security"
    }
]

async def ingest_docs():
    kb = get_knowledge_base()
    for doc in security_docs:
        result = kb.add_document(
            content=doc["content"],
            source=doc["source"],
            collection=doc["collection"]
        )
        print(f"Ingested {doc['source']}: {result}")
    
    # Show stats
    stats = kb.get_collection_stats()
    print(f"\nCollection stats: {stats}")

if __name__ == "__main__":
    asyncio.run(ingest_docs())
