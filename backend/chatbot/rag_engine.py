
from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional
from datetime import datetime
import logging

from .knowledge_base import get_knowledge_base, RAGKnowledgeBase
from .llm_provider import BaseLLMProvider, ConfiguredProvider
from .config import TOP_K_RESULTS

logger = logging.getLogger(__name__)

@dataclass
class RAGResponse:
    answer: str
    sources: List[Dict[str, Any]]
    query: str
    timestamp: str  # Store as ISO string
    confidence: float
    retrieval_stats: Dict[str, Any] = field(default_factory=dict)

class RAGEngine:
    def __init__(self, knowledge_base: Optional[RAGKnowledgeBase] = None, llm_provider: Optional[BaseLLMProvider] = None):
        self.kb = knowledge_base or get_knowledge_base()
        self.llm = llm_provider or ConfiguredProvider()

    def _format_context(self, chunks: List[Dict]) -> str:
        if not chunks:
            return "No relevant context found in the knowledge base."
        formatted = []
        for idx, chunk in enumerate(chunks, 1):
            source = chunk.get("metadata", {}).get("source", "unknown")
            content = chunk.get("content", "")
            formatted.append(f"[Source {idx}: {source}]\n{content}")
        return "\n\n---\n\n".join(formatted)

    def _calculate_confidence(self, chunks: List[Dict]) -> float:
        if not chunks:
            return 0.0
        similarities = [c.get("similarity", 0.0) for c in chunks]
        avg = sum(similarities) / len(similarities)
        high_quality = sum(1 for s in similarities if s > 0.8)
        bonus = min(high_quality * 0.05, 0.15)
        return min(avg + bonus, 1.0)

    async def query(self, user_query: str, collections: Optional[List[str]] = None, top_k: int = TOP_K_RESULTS, system_prompt: Optional[str] = None) -> RAGResponse:
        from datetime import datetime, timezone
        try:
            # Step 1: Retrieve relevant chunks (ignore threshold, always get top_k)
            all_chunks = []
            collections_searched = []

            if collections:
                for col in collections:
                    col_obj = self.kb.collections.get(col)
                    if not col_obj:
                        continue
                    query_embedding = self.kb.embedder.encode([user_query])[0]
                    results = col_obj.query(query_embeddings=[query_embedding], n_results=top_k)
                    docs = results.get("documents", [[]])[0]
                    metadatas = results.get("metadatas", [[]])[0]
                    distances = results.get("distances", [[]])[0]
                    for idx, (doc, meta, dist) in enumerate(zip(docs, metadatas, distances)):
                        similarity = 1 - dist / 2
                        all_chunks.append({
                            "content": doc,
                            "metadata": meta,
                            "similarity": similarity,
                            "distance": dist
                        })
                    collections_searched.append(col)
            else:
                for col, col_obj in self.kb.collections.items():
                    query_embedding = self.kb.embedder.encode([user_query])[0]
                    results = col_obj.query(query_embeddings=[query_embedding], n_results=top_k)
                    docs = results.get("documents", [[]])[0]
                    metadatas = results.get("metadatas", [[]])[0]
                    distances = results.get("distances", [[]])[0]
                    for idx, (doc, meta, dist) in enumerate(zip(docs, metadatas, distances)):
                        similarity = 1 - dist / 2
                        all_chunks.append({
                            "content": doc,
                            "metadata": meta,
                            "similarity": similarity,
                            "distance": dist
                        })
                    collections_searched.append(col)

            # Sort by similarity
            all_chunks.sort(key=lambda x: x.get("similarity", 0.0), reverse=True)
            chunks = all_chunks[:top_k]

            # Step 2: Format context
            context = self._format_context(chunks)

            # Step 3: Generate response
            answer = await self.llm.generate(query=user_query, context=context, system_prompt=system_prompt)

            # Step 4: Prepare sources and stats
            sources = []
            for chunk in chunks:
                meta = chunk.get("metadata", {})
                sources.append({
                    "source": meta.get("source", "unknown"),
                    "similarity": chunk.get("similarity", 0.0),
                    "excerpt": chunk.get("content", "")[:200]
                })

            # Always use ISO string for timestamp
            timestamp = datetime.now(timezone.utc).isoformat()

            confidence = chunks[0]["similarity"] if chunks else 0.0
            retrieval_stats = {
                "chunks_retrieved": len(chunks),
                "collections_searched": collections_searched,
                "avg_similarity": sum([c.get("similarity", 0.0) for c in chunks]) / len(chunks) if chunks else 0.0
            }

            return RAGResponse(
                answer=answer,
                sources=sources,
                query=user_query,
                timestamp=timestamp,
                confidence=confidence,
                retrieval_stats=retrieval_stats
            )

        except Exception as e:
            import logging
            logger = logging.getLogger("rag_engine")
            logger.error(f"RAG query error: {e}")
            # Return a fallback response with ISO string timestamp
            from datetime import datetime, timezone
            return RAGResponse(
                answer="The knowledge base query failed.",
                sources=[],
                query=user_query,
                timestamp=datetime.now(timezone.utc).isoformat(),
                confidence=0.0,
                retrieval_stats={"error": "query failed"}
            )

    async def query_with_history(self, user_query: str, chat_history: List[Dict], **kwargs) -> RAGResponse:
        # Build history context from last 5 messages
        history = chat_history[-5:] if chat_history else []
        history_context = "\n".join(f"{msg.get('role', 'user').capitalize()}: {msg.get('content', '')}" for msg in history)
        enhanced_query = f"Previous conversation:\n{history_context}\n\nCurrent question: {user_query}"
        return await self.query(enhanced_query, **kwargs)

# Singleton pattern for RAGEngine
_rag_engine: Optional[RAGEngine] = None

def get_rag_engine() -> RAGEngine:
    global _rag_engine
    if _rag_engine is None:
        _rag_engine = RAGEngine()
    return _rag_engine
