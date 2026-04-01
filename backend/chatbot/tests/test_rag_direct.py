# test_rag_direct.py
import sys
import os
import asyncio
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(__file__))))

async def test_rag():
    try:
        print("Importing RAG engine...")
        from backend.chatbot.rag_engine import get_rag_engine
        
        print("Getting RAG engine...")
        rag = get_rag_engine()
        
        print("Querying...")
        response = await rag.query("How do I prevent SQL injection?")
        
        print(f"Response type: {type(response)}")
        print(f"Answer: {response.answer}")
        print(f"Sources: {response.sources}")
        print(f"Timestamp: {response.timestamp} (type: {type(response.timestamp)})")
        print(f"Confidence: {response.confidence}")
        
    except Exception as e:
        import traceback
        print(f"Error: {e}")
        print(traceback.format_exc())

if __name__ == "__main__":
    asyncio.run(test_rag())