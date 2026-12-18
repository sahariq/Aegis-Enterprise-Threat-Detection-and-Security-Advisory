from typing import Any, Optional


def source_ip(alert: dict[str, Any]) -> Optional[str]:
    return alert.get("src_ip") or alert.get("source_ip") or alert.get("sourceIp")


def destination_ip(alert: dict[str, Any]) -> Optional[str]:
    return alert.get("dst_ip") or alert.get("destination_ip") or alert.get("destinationIp")


def attack_type(alert: dict[str, Any], default: str = "Unknown") -> str:
    return alert.get("attack_type") or alert.get("type") or alert.get("label") or default
