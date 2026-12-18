import os
from pathlib import Path

from backend.auth import data_dir

VECTOR_DB_PATH = data_dir() / "vector_db"
KNOWLEDGE_DIR = Path(__file__).parent / "src" / "core" / "knowledge"

EMBEDDING_MODEL = os.getenv("EMBEDDING_MODEL", "all-MiniLM-L6-v2")  # Small, fast, CPU-friendly

CHUNK_SIZE = int(os.getenv("CHUNK_SIZE", 500))  # words per chunk
CHUNK_OVERLAP = int(os.getenv("CHUNK_OVERLAP", 50))

TOP_K_RESULTS = int(os.getenv("TOP_K_RESULTS", 5))
SIMILARITY_THRESHOLD = float(os.getenv("SIMILARITY_THRESHOLD", 0.3))

COLLECTIONS = {
    "security": "security_knowledge",
    "mitre": "mitre_attack",
    "policies": "security_policies",
    "ids": "ids_rules",
}
