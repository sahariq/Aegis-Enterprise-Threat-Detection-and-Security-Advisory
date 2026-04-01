import asyncio
import sys
from pathlib import Path

# Ensure imports work when run as script
sys.path.append(str(Path(__file__).parent.parent.parent))

from backend.chatbot.knowledge_base import get_knowledge_base
from backend.chatbot.document_loader import DocumentLoader, MITREAttackLoader
from backend.chatbot.config import KNOWLEDGE_DIR

kb = get_knowledge_base()

async def ingest_sample_security_knowledge():
    print("[INFO] Ingesting sample security knowledge...")
    sample_docs = [
        {
            "content": "SQL Injection is a code injection technique that might destroy your database. Reference: MITRE ATT&CK T1190.",
            "source": "sample_sql_injection",
            "metadata": {"type": "vulnerability", "severity": "critical"}
        },
        {
            "content": "Cross-Site Scripting (XSS) allows attackers to inject client-side scripts. Reference: MITRE ATT&CK T1059.",
            "source": "sample_xss",
            "metadata": {"type": "vulnerability", "severity": "high"}
        },
        {
            "content": "Ransomware is a type of malware that encrypts files. Reference: MITRE ATT&CK T1486.",
            "source": "sample_ransomware",
            "metadata": {"type": "threat", "severity": "critical"}
        },
        {
            "content": "DDoS attacks overwhelm services with traffic. Reference: MITRE ATT&CK T1499.",
            "source": "sample_ddos",
            "metadata": {"type": "threat", "severity": "high"}
        },
        {
            "content": "Phishing is a social engineering attack to steal credentials. Reference: MITRE ATT&CK T1566.",
            "source": "sample_phishing",
            "metadata": {"type": "threat", "severity": "high"}
        },
    ]
    result = kb.add_documents_batch(sample_docs, collection="security")
    print(f"[INFO] Sample docs ingested. Chunks: {result.get('total_chunks', 0)}")
    return result

def ingest_local_documents():
    print(f"[INFO] Ingesting local documents from {KNOWLEDGE_DIR} ...")
    KNOWLEDGE_DIR.mkdir(parents=True, exist_ok=True)
    documents = DocumentLoader.load_directory(KNOWLEDGE_DIR)
    print(f"[INFO] Found {len(documents)} documents.")
    if documents:
        result = kb.add_documents_batch(documents, collection="security")
        print(f"[INFO] Local docs ingested. Chunks: {result.get('total_chunks', 0)}")
        return result
    else:
        print("[INFO] No local documents to ingest.")
        return None

async def ingest_mitre_attack():
    print("[INFO] Downloading and ingesting MITRE ATT&CK data...")
    try:
        mitre_data = await MITREAttackLoader.download_mitre_attack()
        techniques = MITREAttackLoader.parse_techniques(mitre_data)
        result = kb.add_documents_batch(techniques, collection="mitre")
        print(f"[INFO] MITRE ATT&CK ingested. Techniques: {result.get('total_chunks', 0)}")
        return result
    except Exception as e:
        print(f"[WARN] Failed to ingest MITRE ATT&CK: {e}")
        return None

def show_stats():
    print("\n[INFO] Knowledge Base Stats:")
    stats = kb.get_collection_stats()
    total = 0
    print(f"{'Collection':<20} | {'Documents':<10}")
    print("-" * 34)
    for name, info in stats.items():
        count = info.get("document_count", 0)
        print(f"{name:<20} | {count:<10}")
        total += count if count else 0
    print("-" * 34)
    print(f"{'TOTAL':<20} | {total:<10}")

async def main():
    print("""
========================================
  Aegis RAG Knowledge Base Ingestion
========================================
    """)
    await ingest_sample_security_knowledge()
    await ingest_mitre_attack()
    ingest_local_documents()
    show_stats()
    print("\n[INFO] Ingestion complete! Knowledge base is ready.")

if __name__ == "__main__":
    asyncio.run(main())
