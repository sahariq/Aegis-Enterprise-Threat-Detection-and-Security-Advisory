import hashlib
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Optional

from chromadb import PersistentClient, Settings
from sentence_transformers import SentenceTransformer

from backend.core.singleton import singleton

from .config import (
    CHUNK_OVERLAP,
    CHUNK_SIZE,
    COLLECTIONS,
    EMBEDDING_MODEL,
    SIMILARITY_THRESHOLD,
    TOP_K_RESULTS,
    VECTOR_DB_PATH,
)

logger = logging.getLogger(__name__)

Chunk = dict[str, Any]


def _split(text: str, size: int = CHUNK_SIZE, overlap: int = CHUNK_OVERLAP) -> list[str]:
    words = text.split()
    if len(words) <= size:
        return [text.strip()] if words else []
    last_start = max(len(words) - overlap, 1)
    return [" ".join(words[start : start + size]) for start in range(0, last_start, size - overlap)]


def _chunk_id(chunk: str, source: str) -> str:
    return hashlib.md5(f"{source}:{chunk[:100]}".encode("utf-8")).hexdigest()[:16]


class RAGKnowledgeBase:
    def __init__(self, persist_directory: Path = VECTOR_DB_PATH):
        persist_directory.mkdir(parents=True, exist_ok=True)
        self.client = PersistentClient(
            path=str(persist_directory), settings=Settings(allow_reset=True, anonymized_telemetry=False)
        )
        self.embedder = SentenceTransformer(EMBEDDING_MODEL)
        self.collections = {key: self.client.get_or_create_collection(name=name) for key, name in COLLECTIONS.items()}

    def _collection(self, key: str):
        if key not in self.collections:
            self.collections[key] = self.client.get_or_create_collection(name=COLLECTIONS.get(key, key))
        return self.collections[key]

    def add_document(
        self, content: str, source: str, collection: str = "security", metadata: Optional[dict] = None
    ) -> dict[str, Any]:
        chunks = _split(content)
        if not chunks:
            return {"status": "skipped", "reason": "empty content"}
        ids = [_chunk_id(chunk, source) for chunk in chunks]
        shared = {**(metadata or {}), "source": source, "ingested_at": datetime.now(timezone.utc).isoformat()}
        self._collection(collection).upsert(
            ids=ids,
            embeddings=self.embedder.encode(chunks),
            documents=chunks,
            metadatas=[{**shared, "chunk_index": index} for index in range(len(chunks))],
        )
        return {"status": "success", "source": source, "chunks": len(chunks), "ids": ids}

    def add_documents_batch(self, documents: list[dict], collection: str = "security") -> dict[str, Any]:
        results = [
            self.add_document(
                document.get("content", ""), document.get("source", "unknown"), collection, document.get("metadata")
            )
            for document in documents
        ]
        added = [result for result in results if result["status"] == "success"]
        return {
            "total_documents": len(documents),
            "successful": len(added),
            "failed": len(results) - len(added),
            "total_chunks": sum(result["chunks"] for result in added),
            "details": results,
        }

    def search(self, query: str, collections: Iterable[str], top_k: int = TOP_K_RESULTS) -> list[Chunk]:
        """The closest chunks across several collections, best first."""
        embedding = self.embedder.encode([query])[0]
        chunks = [
            chunk
            for key in collections
            if key in self.collections
            for chunk in self._nearest(self.collections[key], embedding, top_k)
        ]
        return sorted(chunks, key=lambda chunk: chunk["similarity"], reverse=True)[:top_k]

    def retrieve(
        self,
        query: str,
        collection: str = "security",
        top_k: int = TOP_K_RESULTS,
        min_similarity: float = SIMILARITY_THRESHOLD,
    ) -> list[Chunk]:
        chunks = self.search(query, [collection], top_k)
        return [
            {**chunk, "rank": rank} for rank, chunk in enumerate(chunks, 1) if chunk["similarity"] >= min_similarity
        ]

    @staticmethod
    def _nearest(collection, embedding, top_k: int) -> list[Chunk]:
        found = collection.query(query_embeddings=[embedding], n_results=top_k)
        rows = zip(found["documents"][0], found["metadatas"][0], found["distances"][0])
        # Chroma returns squared L2 distance; on unit vectors this converts it to cosine similarity.
        return [{"content": text, "metadata": meta, "similarity": 1 - distance / 2} for text, meta, distance in rows]

    def get_collection_stats(self) -> dict[str, Any]:
        return {
            key: {"document_count": collection.count(), "collection_name": collection.name}
            for key, collection in self.collections.items()
        }

    def clear_collection(self, collection: str) -> None:
        name = COLLECTIONS.get(collection, collection)
        self.client.delete_collection(name)
        self.collections[collection] = self.client.get_or_create_collection(name=name)


@singleton
def get_knowledge_base() -> RAGKnowledgeBase:
    from .ingest import add_starter_documents

    knowledge_base = RAGKnowledgeBase()
    if knowledge_base.collections["security"].count() == 0:
        add_starter_documents(knowledge_base)
    return knowledge_base
