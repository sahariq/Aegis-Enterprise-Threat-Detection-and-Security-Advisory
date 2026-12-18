import re
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Optional

from backend.pentest.repository import ScanRepository

from .alert_text import format_alert

Alert = dict[str, Any]
AlertFinder = Callable[[str], Optional[Alert]]

MAX_STORED = 500

_REFERENCE = re.compile(r"\b(?=[\w-]*\d)[A-Za-z0-9][\w-]{5,}")


class PushedAlerts:
    """Alerts that other components sent to the chatbot, oldest dropped first."""

    def __init__(self) -> None:
        self._alerts: OrderedDict[str, Alert] = OrderedDict()

    def add(self, alert: Alert) -> bool:
        if not alert.get("id"):
            return False
        self._alerts[alert["id"]] = alert
        if len(self._alerts) > MAX_STORED:
            self._alerts.popitem(last=False)
        return True

    def find(self, alert_id: str) -> Optional[Alert]:
        return self._alerts.get(alert_id)


@dataclass(frozen=True)
class Reference:
    id: str
    description: str


class ReferenceResolver:
    """Finds the alert or scan whose ID appears in a chat message."""

    def __init__(self, finders: Iterable[AlertFinder], scans: ScanRepository):
        self._finders = tuple(finders)
        self._scans = scans

    def find_alert(self, alert_id: str) -> Optional[Alert]:
        return next((alert for find in self._finders if (alert := find(alert_id))), None)

    def resolve(self, message: str) -> Optional[Reference]:
        for candidate in _REFERENCE.findall(message):
            alert = self.find_alert(candidate)
            if alert:
                return Reference(candidate, format_alert(alert))
            scan = self._scans.get(candidate.removeprefix("scan-"))
            if scan:
                return Reference(candidate, self._describe_scan(scan))
        return None

    @staticmethod
    def _describe_scan(scan: dict[str, Any]) -> str:
        ports = [port for host in scan.get("result", {}).get("hosts", []) for port in host["ports"]]
        open_ports = ", ".join(f"{port['port']}/{port['protocol']} ({port['service']})" for port in ports)
        total = sum(port.get("vuln_count", 0) for port in ports)
        return (
            f"[PENTEST SCAN: {scan['id']}] Target: {scan['target']} | Status: {scan['status']} | "
            f"Open Ports: {open_ports or 'No open ports'} | Vulnerabilities: {total}."
        )
