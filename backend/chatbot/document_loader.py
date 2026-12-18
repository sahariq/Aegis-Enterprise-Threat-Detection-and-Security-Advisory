from pathlib import Path
import json
from typing import List, Dict, Any, Optional

class DocumentLoader:
    @staticmethod
    def load_text(file_path: Path) -> str:
        with open(file_path, encoding='utf-8') as f:
            return f.read()

    @staticmethod
    def load_markdown(file_path: Path) -> str:
        return DocumentLoader.load_text(file_path)

    @staticmethod
    def load_json(file_path: Path) -> List[Dict[str, Any]]:
        with open(file_path, encoding='utf-8') as f:
            data = json.load(f)
        if isinstance(data, list):
            docs = []
            for item in data:
                if isinstance(item, dict):
                    content_parts = []
                    for field in ["description", "content", "text", "summary", "details"]:
                        if field in item and item[field]:
                            content_parts.append(f"{field.capitalize()}: {item[field]}")
                    content = "\n".join(content_parts)
                    meta = {k: v for k, v in item.items() if k not in ["description", "content", "text", "summary", "details"]}
                    docs.append({"content": content, "metadata": meta})
            return docs
        elif isinstance(data, dict):
            return [data]
        else:
            return []

    @staticmethod
    def load_pdf(file_path: Path) -> str:
        try:
            from pypdf import PdfReader
        except ImportError:
            raise ImportError("pypdf not installed. Run: pip install pypdf")
        reader = PdfReader(str(file_path))
        text = []
        for page in reader.pages:
            text.append(page.extract_text() or "")
        return "\n\n".join(text)

    @staticmethod
    def load_docx(file_path: Path) -> str:
        try:
            from docx import Document
        except ImportError:
            raise ImportError("python-docx not installed. Run: pip install python-docx")
        doc = Document(str(file_path))
        paragraphs = [p.text for p in doc.paragraphs if p.text.strip()]
        return "\n\n".join(paragraphs)

    @classmethod
    def load_file(cls, file_path: Path) -> Dict[str, Any]:
        ext = file_path.suffix.lower()
        loaders = {
            ".txt": cls.load_text,
            ".md": cls.load_markdown,
            ".json": cls.load_json,
            ".pdf": cls.load_pdf,
            ".docx": cls.load_docx,
        }
        if ext not in loaders:
            raise ValueError(f"Unsupported file extension: {ext}")
        content = loaders[ext](file_path)
        if ext == ".json" and isinstance(content, list):
            return {"documents": content, "source": str(file_path)}
        else:
            return {
                "content": content,
                "source": str(file_path),
                "metadata": {"filename": file_path.name, "type": ext}
            }

    @classmethod
    def load_directory(cls, directory: Path, extensions: Optional[List[str]] = None, recursive: bool = True) -> List[Dict]:
        if extensions is None:
            extensions = [".txt", ".md", ".json", ".pdf", ".docx"]
        pattern = "**/*" if recursive else "*"
        files = [f for f in directory.glob(pattern) if f.is_file() and f.suffix.lower() in extensions]
        documents = []
        for file_path in files:
            try:
                result = cls.load_file(file_path)
                if "documents" in result:
                    for doc in result["documents"]:
                        doc["source"] = result["source"]
                        documents.append(doc)
                else:
                    documents.append(result)
            except Exception as e:
                print(f"[WARN] Failed to load {file_path}: {e}")
        return documents

class MITREAttackLoader:
    MITRE_URL = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"

    @classmethod
    async def download_mitre_attack(cls) -> Dict:
        import aiohttp
        async with aiohttp.ClientSession() as session:
            async with session.get(cls.MITRE_URL) as resp:
                resp.raise_for_status()
                return await resp.json(content_type=None)  # GitHub serves it as text/plain

    @classmethod
    def parse_techniques(cls, mitre_data: Dict) -> List[Dict]:
        objects = mitre_data.get("objects", [])
        techniques = []
        for obj in objects:
            if obj.get("type") == "attack-pattern":
                ext_refs = obj.get("external_references", [])
                technique_id = None
                for ref in ext_refs:
                    if ref.get("source_name") == "mitre-attack":
                        technique_id = ref.get("external_id")
                        break
                if not technique_id:
                    continue
                name = obj.get("name", "")
                description = obj.get("description", "")
                detection = obj.get("x_mitre_detection", "")
                platforms = obj.get("x_mitre_platforms", [])
                kill_chain = obj.get("kill_chain_phases", [])
                kill_chain_str = ", ".join([k.get("phase_name", "") for k in kill_chain])
                content = f"Technique ID: {technique_id}\nName: {name}\nDescription: {description}\nDetection: {detection}\nPlatforms: {', '.join(platforms)}\nKill Chain Phases: {kill_chain_str}"
                techniques.append({
                    "content": content,
                    "source": f"mitre_attack_{technique_id}",
                    "metadata": {
                        "technique_id": technique_id,
                        "name": name,
                        "platforms": platforms,
                        "kill_chain_phases": kill_chain_str
                    }
                })
        return techniques
