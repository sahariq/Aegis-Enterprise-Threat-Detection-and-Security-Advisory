import os
import hashlib
import json
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Optional

import chromadb
from chromadb import PersistentClient, Settings
from sentence_transformers import SentenceTransformer

from .config import (
    VECTOR_DB_PATH, COLLECTIONS, CHUNK_SIZE, CHUNK_OVERLAP,
    EMBEDDING_MODEL, TOP_K_RESULTS, SIMILARITY_THRESHOLD
)

class RAGKnowledgeBase:
    def __init__(self, persist_directory: Optional[Path] = None):
        self.persist_directory = Path(persist_directory) if persist_directory else VECTOR_DB_PATH
        self.persist_directory.mkdir(parents=True, exist_ok=True)
        self.client = PersistentClient(
            path=str(self.persist_directory),
            settings=Settings(allow_reset=True, anonymized_telemetry=False)
        )
        self.embedder = SentenceTransformer(EMBEDDING_MODEL)
        self.collections = {}
        for key, name in COLLECTIONS.items():
            self.collections[key] = self.client.get_or_create_collection(name=name)
        print(f"[RAGKnowledgeBase] Initialized with {len(self.collections)} collections: {list(self.collections.keys())}")

    def _generate_doc_id(self, content: str, source: str) -> str:
        base = f"{source}:{content[:100]}"
        return hashlib.md5(base.encode("utf-8")).hexdigest()[:16]

    def _chunk_text(self, text: str, chunk_size: int = CHUNK_SIZE, overlap: int = CHUNK_OVERLAP) -> List[str]:
        words = text.split()
        if len(words) <= chunk_size:
            return [text.strip()] if text.strip() else []
        chunks = []
        start = 0
        while start < len(words):
            end = min(start + chunk_size, len(words))
            chunk = " ".join(words[start:end])
            if chunk.strip():
                chunks.append(chunk)
            if end == len(words):
                break
            start += chunk_size - overlap
            if start < 0 or start >= len(words):
                break
        return chunks

    def add_document(self, content: str, source: str, collection: str = "security", metadata: Optional[Dict] = None) -> Dict:
        chunks = self._chunk_text(content)
        if not chunks:
            return {"status": "skipped", "reason": "empty content"}
        embeddings = self.embedder.encode(chunks)
        ids = [self._generate_doc_id(chunk, source) for chunk in chunks]
        from datetime import datetime, timezone
        now = datetime.now(timezone.utc).isoformat()
        metadatas = []
        for idx, chunk in enumerate(chunks):
            meta = metadata.copy() if metadata else {}
            meta.update({
                "source": source,
                "ingested_at": now,
                "chunk_index": idx
            })
            metadatas.append(meta)
        col = self.collections.get(collection)
        if not col:
            col = self.client.get_or_create_collection(name=COLLECTIONS.get(collection, collection))
            self.collections[collection] = col
        col.upsert(ids=ids, embeddings=embeddings, documents=chunks, metadatas=metadatas)
        return {"status": "success", "source": source, "chunks": len(chunks), "ids": ids}

    def add_documents_batch(self, documents: List[Dict], collection: str = "security") -> Dict:
        results = []
        successful = 0
        failed = 0
        total_chunks = 0
        for doc in documents:
            res = self.add_document(
                content=doc.get("content", ""),
                source=doc.get("source", "unknown"),
                collection=collection,
                metadata=doc.get("metadata")
            )
            results.append(res)
            if res.get("status") == "success":
                successful += 1
                total_chunks += res.get("chunks", 0)
            else:
                failed += 1
        return {
            "total_documents": len(documents),
            "successful": successful,
            "failed": failed,
            "total_chunks": total_chunks,
            "details": results
        }

    def retrieve(self, query: str, collection: str = "security", top_k: int = TOP_K_RESULTS, filter_metadata: Optional[Dict] = None, min_similarity: float = SIMILARITY_THRESHOLD) -> List[Dict]:
        col = self.collections.get(collection)
        if not col:
            return []
        query_embedding = self.embedder.encode([query])[0]
        where = filter_metadata if filter_metadata else None
        results = col.query(
            query_embeddings=[query_embedding],
            n_results=top_k,
            where=where
        )
        docs = results.get("documents", [[]])[0]
        metadatas = results.get("metadatas", [[]])[0]
        distances = results.get("distances", [[]])[0]
        output = []
        for idx, (doc, meta, dist) in enumerate(zip(docs, metadatas, distances)):
            similarity = 1 - dist / 2  # squared L2 distance to cosine similarity
            if similarity >= min_similarity:
                output.append({
                    "content": doc,
                    "metadata": meta,
                    "similarity": similarity,
                    "rank": idx + 1
                })
        return output

    def retrieve_multi_collection(self, query: str, collections: Optional[List[str]] = None, top_k: int = TOP_K_RESULTS) -> Dict:
        collections = collections or list(self.collections.keys())
        results = {}
        for col_name in collections:
            results[col_name] = self.retrieve(query, collection=col_name, top_k=top_k)
        return results

    def get_collection_stats(self) -> Dict:
        stats = {}
        for key, col in self.collections.items():
            count = col.count() if hasattr(col, "count") else None
            stats[key] = {
                "document_count": count,
                "collection_name": col.name if hasattr(col, "name") else key
            }
        return stats

    def clear_collection(self, collection: str) -> bool:
        name = COLLECTIONS.get(collection, collection)
        try:
            self.client.delete_collection(name)
            self.collections[collection] = self.client.get_or_create_collection(name=name)
            return True
        except Exception:
            return False

    def delete_by_source(self, source: str, collection: str = "security") -> int:
        col = self.collections.get(collection)
        if not col:
            return 0
        # Query all docs with matching source
        results = col.get(where={"source": source})
        ids = results.get("ids", [])
        if not ids:
            return 0
        col.delete(ids=ids)
        return len(ids)

# Singleton pattern for RAGKnowledgeBase
_knowledge_base: Optional[RAGKnowledgeBase] = None

def get_knowledge_base() -> RAGKnowledgeBase:
    global _knowledge_base
    if _knowledge_base is None:
        _knowledge_base = RAGKnowledgeBase()
        if _knowledge_base.collections["security"].count() == 0:
            from .ingest import add_starter_documents
            add_starter_documents(_knowledge_base)
    return _knowledge_base
