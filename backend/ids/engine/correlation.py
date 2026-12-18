import logging
from typing import Any

from backend.pentest.repository import ScanRepository

logger = logging.getLogger(__name__)

Alert = dict[str, Any]


class CorrelationEngine:
    """Escalates an alert when a scan has shown its target to be vulnerable."""

    def __init__(self, scans: ScanRepository):
        self._scans = scans

    def enrich_alert(self, alert: Alert) -> Alert:
        ip = alert.get("dst_ip") or alert.get("destination_ip")
        port = alert.get("dst_port") or alert.get("destination_port")
        host = self._scans.find_host(ip) if ip else None
        if host is None:
            return alert

        vulnerabilities = self._vulnerabilities(host, port)
        if not vulnerabilities:
            alert.setdefault("meta", {})["asset_known"] = True
            return alert

        logger.warning("Attack on %s:%s matches a known vulnerability", ip, port)
        alert["severity"] = "critical"
        alert["score"] = 1.0
        alert["correlation_context"] = {
            "is_vulnerable": True,
            "asset_known": True,
            "vulnerabilities": vulnerabilities,
            "message": f"CRITICAL: Target is vulnerable to {len(vulnerabilities)} known CVEs.",
        }
        alert.setdefault("tags", []).extend(["KNOWN_VULNERABILITY", "EXPLOIT_ATTEMPT"])
        return alert

    @staticmethod
    def _vulnerabilities(host: dict[str, Any], port: Any) -> list[dict[str, Any]]:
        return [
            vulnerability
            for candidate in host.get("ports", [])
            if str(candidate.get("port")) == str(port)
            for vulnerability in candidate.get("vulnerabilities", [])
        ]
