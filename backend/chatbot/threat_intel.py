import ipaddress
from typing import Any

_PRIVATE_NETWORKS = tuple(map(ipaddress.ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))

_TECHNIQUES = {
    "T1190": "Exploit Public-Facing Application",
    "T1059": "Command and Scripting Interpreter",
    "T1486": "Data Encrypted for Impact",
    "T1499": "Endpoint Denial of Service",
    "T1566": "Phishing",
}


def _is_private(ip: str) -> bool:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(address in network for network in _PRIVATE_NETWORKS)


def ip_reputation(ip: str) -> dict[str, Any]:
    if _is_private(ip):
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


def search_mitre(keyword: str) -> list[dict[str, str]]:
    keyword = keyword.lower()
    return [
        {"technique_id": technique_id, "name": name}
        for technique_id, name in _TECHNIQUES.items()
        if keyword in name.lower() or keyword in technique_id.lower()
    ]
