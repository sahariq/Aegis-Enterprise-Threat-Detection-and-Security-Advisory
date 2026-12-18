import asyncio
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from statistics import mean
from typing import Any, Optional

from .config import TOP_K_RESULTS
from .knowledge_base import RAGKnowledgeBase
from .llm_provider import BaseLLMProvider

logger = logging.getLogger(__name__)

EXCERPT_CHARACTERS = 200


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class RAGResponse:
    answer: str
    query: str
    sources: list[dict[str, Any]] = field(default_factory=list)
    confidence: float = 0.0
    retrieval_stats: dict[str, Any] = field(default_factory=dict)
    timestamp: str = field(default_factory=_now)


class RAGEngine:
    def __init__(self, knowledge_base: RAGKnowledgeBase, llm_provider: BaseLLMProvider):
        self._knowledge = knowledge_base
        self._llm = llm_provider

    async def query(
        self, user_query: str, collections: Optional[list[str]] = None, top_k: int = TOP_K_RESULTS
    ) -> RAGResponse:
        searched = [name for name in collections or self._knowledge.collections if name in self._knowledge.collections]
        try:
            chunks = await asyncio.to_thread(self._knowledge.search, user_query, searched, top_k)
            answer = await self._llm.generate(user_query, self._format(chunks))
        except Exception:
            logger.exception("The knowledge base query failed")
            return RAGResponse(
                "The knowledge base query failed.", user_query, retrieval_stats={"error": "query failed"}
            )
        return RAGResponse(
            answer=answer,
            query=user_query,
            sources=[
                {
                    "source": chunk["metadata"].get("source", "unknown"),
                    "similarity": chunk["similarity"],
                    "excerpt": chunk["content"][:EXCERPT_CHARACTERS],
                }
                for chunk in chunks
            ],
            confidence=chunks[0]["similarity"] if chunks else 0.0,
            retrieval_stats={
                "chunks_retrieved": len(chunks),
                "collections_searched": searched,
                "avg_similarity": mean(chunk["similarity"] for chunk in chunks) if chunks else 0.0,
            },
        )

    @staticmethod
    def _format(chunks: list[dict[str, Any]]) -> str:
        if not chunks:
            return "No relevant context found in the knowledge base."
        return "\n\n---\n\n".join(
            f"[Source {number}: {chunk['metadata'].get('source', 'unknown')}]\n{chunk['content']}"
            for number, chunk in enumerate(chunks, 1)
        )
