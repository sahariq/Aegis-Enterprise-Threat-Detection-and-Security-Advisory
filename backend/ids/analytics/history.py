from collections import deque
from datetime import datetime, timezone
from typing import Any

from backend.ids.alerts.fields import attack_type, source_ip

MAX_ALERTS = 20_000


def parse_utc(value: str) -> datetime:
    """Timestamps without an offset are in the server's local time."""
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)


class AlertHistory:
    """The alerts sent to dashboards since the server started."""

    def __init__(self) -> None:
        self._alerts: deque[dict[str, Any]] = deque(maxlen=MAX_ALERTS)

    def record(self, alert: dict[str, Any]) -> None:
        if str(alert.get("label", "")).upper() == "BENIGN":
            return
        try:
            timestamp = parse_utc(alert["timestamp"])
        except (KeyError, ValueError, TypeError, AttributeError):
            return
        self._alerts.append(
            {
                "timestamp": timestamp,
                "severity": str(alert.get("severity", "info")).lower(),
                "attack_type": attack_type(alert),
                "source_ip": source_ip(alert) or "Unknown",
                "confidence": alert.get("confidence", alert.get("score", 0)),
            }
        )

    def between(self, start: datetime, end: datetime) -> list[dict[str, Any]]:
        return [alert for alert in list(self._alerts) if start <= alert["timestamp"] <= end]
