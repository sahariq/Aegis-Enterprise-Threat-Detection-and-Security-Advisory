# ingest_knowledge_safe.py
import sys
import os
import time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(__file__))))

print("Importing required modules...")
try:
    from backend.chatbot.knowledge_base import get_knowledge_base
    print("✓ Knowledge base imported")
except Exception as e:
    print(f"Failed to import knowledge_base: {e}")
    sys.exit(1)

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

def ingest_docs():
    print("Getting knowledge base...")
    kb = get_knowledge_base()
    
    for i, doc in enumerate(security_docs):
        print(f"\nIngesting document {i+1}/{len(security_docs)}: {doc['source']}")
        try:
            result = kb.add_document(
                content=doc["content"],
                source=doc["source"],
                collection=doc["collection"]
            )
            print(f"  ✓ Result: {result}")
        except Exception as e:
            print(f"  ✗ Error: {e}")
        time.sleep(1)  # Small delay between documents
    
    # Show stats
    print("\n" + "="*50)
    print("Final collection stats:")
    try:
        stats = kb.get_collection_stats()
        print(stats)
    except Exception as e:
        print(f"Error getting stats: {e}")

if __name__ == "__main__":
    print("Starting ingestion...")
    ingest_docs()
    print("\nDone!")