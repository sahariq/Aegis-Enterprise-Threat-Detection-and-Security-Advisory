import os
from pathlib import Path

# =========================
# Path Configuration
# =========================
BASE_DIR = Path(__file__).parent
VECTOR_DB_PATH = BASE_DIR / "vector_db"
KNOWLEDGE_DIR = BASE_DIR / "src" / "core" / "knowledge"

# =========================
# Embedding Configuration
# =========================
EMBEDDING_MODEL = os.getenv("EMBEDDING_MODEL", "all-MiniLM-L6-v2")  # Small, fast, CPU-friendly
EMBEDDING_DIMENSION = int(os.getenv("EMBEDDING_DIMENSION", 384))

# =========================
# Chunking Configuration
# =========================
CHUNK_SIZE = int(os.getenv("CHUNK_SIZE", 500))  # tokens per chunk
CHUNK_OVERLAP = int(os.getenv("CHUNK_OVERLAP", 50))

# =========================
# Retrieval Configuration
# =========================
TOP_K_RESULTS = int(os.getenv("TOP_K_RESULTS", 5))
SIMILARITY_THRESHOLD = float(os.getenv("SIMILARITY_THRESHOLD", 0.3))

# =========================
# LLM Configuration (Ollama only)
# =========================
LLM_PROVIDER = os.getenv("LLM_PROVIDER", "ollama")
OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama2")

# =========================
# Collections
# =========================
COLLECTIONS = {
    "security": "security_knowledge",
    "mitre": "mitre_attack",
    "policies": "security_policies",
    "ids": "ids_rules"
}
