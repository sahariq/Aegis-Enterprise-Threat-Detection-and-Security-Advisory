import asyncio
import sys
from pathlib import Path

# Add parent path for imports
sys.path.append(str(Path(__file__).parent.parent.parent))

from backend.chatbot.knowledge_base import get_knowledge_base
from backend.chatbot.rag_engine import get_rag_engine

async def test_rag():
    try:
        print("[TEST] Starting RAG manual test...")
        kb = get_knowledge_base()
        rag = get_rag_engine()

        # Add a test document
        test_doc = {
            "content": "A buffer overflow occurs when data exceeds a buffer's storage capacity, leading to adjacent memory corruption. Mitigation includes bounds checking and using safe functions.",
            "source": "manual_test_buffer_overflow",
            "metadata": {"type": "vulnerability", "severity": "high"}
        }
        add_result = kb.add_document(**test_doc)
        print(f"[TEST] Document added: {add_result}")

        # Query the RAG engine
        question = "How can buffer overflows be prevented?"
        print(f"[TEST] Querying: {question}")
        response = await rag.query(user_query=question, collections=["security"], top_k=3)

        print("\n--- RAG Test Results ---")
        print(f"Question: {question}")
        print(f"Answer: {response.answer}")
        print(f"Confidence: {response.confidence:.2f}")
        print(f"Sources: {[s['source'] for s in response.sources]}")
        print(f"Retrieval Stats: {response.retrieval_stats}")
        print(f"Timestamp: {response.timestamp}")
        return True
    except Exception as e:
        print(f"[ERROR] RAG test failed: {e}")
        if "Connection refused" in str(e) or "Failed to connect" in str(e):
            print("[HINT] Is Ollama running? Start it with: ollama serve")
        return False

if __name__ == "__main__":
    result = asyncio.run(test_rag())
    if result:
        print("\n✅ RAG test passed!")
    else:
        print("\n❌ RAG test failed!")
