"""Converts alerts to and from the one-line format analysts copy out of the dashboard."""

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Optional
from zoneinfo import ZoneInfo

from backend.ids.alerts.fields import attack_type, destination_ip, source_ip

_PKT = ZoneInfo("Asia/Karachi")
_BENIGN_TYPES = ("benign", "nondoh", "benign-doh")

_ALERT_LINE = re.compile(
    r"""
    (?P<timestamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[\d.]*(?:Z|[+-]\d{2}:\d{2})?|\d+:\d+:\d+\s*(?:AM|PM)?)[\t ]+
    (?P<src_ip>[\d.]+:\d+)[\t ]+
    (?P<dst_ip>[\d.]+:\d+)[\t ]+
    (?P<protocol>[\w/]+)[\t ]+
    (?P<attack_type>\S+)[\t ]+
    (?P<severity>critical|high|medium|low|info)[\t ]+
    (?P<confidence>[\d.]+%)[\t ]+
    (?P<label>ATTACK|BENIGN)
    """,
    re.IGNORECASE | re.VERBOSE,
)


@dataclass(frozen=True)
class AlertLine:
    timestamp: str
    src_ip: str
    dst_ip: str
    protocol: str
    attack_type: str
    severity: str
    confidence: str
    label: str

    @property
    def is_benign(self) -> bool:
        return self.label.upper() == "BENIGN" or self.attack_type.lower() in _BENIGN_TYPES


def parse_latest_alert(text: str) -> Optional[AlertLine]:
    matches = list(_ALERT_LINE.finditer(text))
    if not matches:
        return None
    fields = {name: value.strip() for name, value in matches[-1].groupdict().items()}
    return AlertLine(**{**fields, "severity": fields["severity"].lower()})


def without_alerts(text: str) -> str:
    return _ALERT_LINE.sub("", text).strip()


def _percentage(score: Any) -> str:
    try:
        value = float(score)
    except (TypeError, ValueError):
        return "N/A"
    return f"{int(value * 100 if value <= 1 else value)}%"


def format_alert(alert: dict[str, Any]) -> str:
    return "\t".join(
        (
            str(alert.get("timestamp", "")),
            f"{source_ip(alert) or '?'}:{alert.get('src_port', '?')}",
            f"{destination_ip(alert) or '?'}:{alert.get('dst_port', '?')}",
            alert.get("proto") or alert.get("protocol") or "TCP",
            attack_type(alert),
            alert.get("severity", "unknown"),
            _percentage(alert.get("score", alert.get("confidence", 0))),
            alert.get("label", "ATTACK"),
        )
    )


def to_pkt(timestamp: str) -> str:
    try:
        moment = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    except ValueError:
        return timestamp
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(_PKT).strftime("%d %b %Y, %I:%M:%S %p PKT")
