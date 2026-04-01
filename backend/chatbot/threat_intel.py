"""Threat intelligence module for Aegis chatbot.

This implementation is intentionally lightweight so the chatbot can run
standalone for demo/testing. It provides the methods expected by the
chatbot API (`map_to_mitre`, `check_ip_reputation`, etc.) with simple,
mocked behaviour and optional RAG-backed enrichment where available.
"""

from typing import Any, Dict, List, Optional


class ThreatIntelligence:
    """ThreatIntelligence class used by the advisory chatbot."""

    def __init__(self, knowledge_base: Optional[Any] = None):
        # Optional handle to RAG knowledge base (if passed explicitly)
        self.knowledge_base = knowledge_base
        self.threat_feeds: List[str] = ["CVE Database", "MITRE ATT&CK", "Security Advisories"]

    async def get_threat_context(self, query: str) -> str:
        """Get threat intelligence context for a query (best-effort, non-fatal)."""
        if self.knowledge_base:
            try:
                # `retrieve` is synchronous in our RAGKnowledgeBase
                results = self.knowledge_base.retrieve(
                    query=query,
                    collection="security",
                    top_k=3,
                )
                if results:
                    return "\n".join(r.get("content", "") for r in results if r.get("content"))
            except Exception:
                # If anything goes wrong, just fall back to empty context
                pass

        return ""

    async def enrich_response(self, query: str, base_response: str) -> str:
        """Enrich a response with threat intelligence context."""
        threat_context = await self.get_threat_context(query)
        if threat_context:
            return f"{base_response}\n\n[Threat Intelligence]\n{threat_context}"
        return base_response

    def get_available_feeds(self) -> List[str]:
        """Return list of available threat feeds."""
        return list(self.threat_feeds)

    # ------------------------------------------------------------------
    # API-shape methods expected by `advisor.py` and `app.py`
    # ------------------------------------------------------------------

    async def map_to_mitre(self, text: str) -> List[Dict[str, str]]:
        """
        Very lightweight MITRE mapping.

        For now this is purely keyword based so the chatbot can run
        without external services or a fully-populated MITRE collection.
        """
        ttp_map: List[Dict[str, str]] = []
        lower = text.lower()

        def add(technique_id: str, name: str):
            ttp_map.append(
                {
                    "technique_id": technique_id,
                    "technique_name": name,
                    "source": "mock_mitre_mapper",
                }
            )

        if any(k in lower for k in ["sql injection", "sqli", "database injection"]):
            add("T1190", "Exploit Public-Facing Application")
        if any(k in lower for k in ["xss", "cross-site scripting"]):
            add("T1059", "Command and Scripting Interpreter")
        if any(k in lower for k in ["ransomware", "encrypt files", "decrypt key"]):
            add("T1486", "Data Encrypted for Impact")
        if any(k in lower for k in ["ddos", "denial of service", "traffic flood"]):
            add("T1499", "Endpoint Denial of Service")
        if any(k in lower for k in ["phishing", "phish", "spoofed email"]):
            add("T1566", "Phishing")

        return ttp_map

    async def check_ip_reputation(self, ip: str) -> Dict[str, Any]:
        """
        Simple mock IP reputation check.

        In real deployments this would call AbuseIPDB or another threat
        intel service. For now we just flag obviously private ranges as
        low-risk and everything else as unknown.
        """
        private_prefixes = ("10.", "192.168.", "172.16.", "172.17.", "172.18.", "172.19.", "172.20.", "172.21.",
                            "172.22.", "172.23.", "172.24.", "172.25.", "172.26.", "172.27.", "172.28.", "172.29.",
                            "172.30.", "172.31.")

        if ip.startswith(private_prefixes):
            return {
                "ip": ip,
                "reputation": "low_risk_internal",
                "score": 0,
                "sources_checked": [],
                "notes": "Private/internal IP address (RFC1918); external reputation not applicable.",
            }

        return {
            "ip": ip,
            "reputation": "unknown",
            "score": 50,
            "sources_checked": ["mock_abuse_ipdb"],
            "notes": "No real reputation service configured; this is a placeholder result.",
        }

    def search_mitre_techniques(self, keyword: str) -> List[Dict[str, str]]:
        """
        Simple in-memory MITRE search over a tiny static index.

        This backs the `/api/mitre/search` endpoint for demo purposes.
        """
        keyword_lower = keyword.lower()
        techniques = [
            {"technique_id": "T1190", "name": "Exploit Public-Facing Application"},
            {"technique_id": "T1059", "name": "Command and Scripting Interpreter"},
            {"technique_id": "T1486", "name": "Data Encrypted for Impact"},
            {"technique_id": "T1499", "name": "Endpoint Denial of Service"},
            {"technique_id": "T1566", "name": "Phishing"},
        ]
        return [t for t in techniques if keyword_lower in t["name"].lower() or keyword_lower in t["technique_id"].lower()]

    async def get_ip_intelligence(self, ip: str) -> Dict[str, Any]:
        """
        Backwards-compatible wrapper used by `/api/threat/ip/{ip_address}`.
        """
        return await self.check_ip_reputation(ip)