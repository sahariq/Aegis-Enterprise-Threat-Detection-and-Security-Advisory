import pytest

from backend.ids.engine.correlation import CorrelationEngine
from backend.pentest.repository import ScanRepository


@pytest.fixture
def engine(scan):
    scans = ScanRepository()
    scans.add(scan)
    return CorrelationEngine(scans)


def test_attack_on_a_vulnerable_port_is_escalated(engine):
    alert = engine.enrich_alert({"dst_ip": "10.0.0.4", "dst_port": 80, "severity": "medium"})
    assert alert["severity"] == "critical" and "KNOWN_VULNERABILITY" in alert["tags"]


def test_attack_on_a_safe_port_is_not_escalated(engine):
    alert = engine.enrich_alert({"dst_ip": "10.0.0.4", "dst_port": 22, "severity": "medium"})
    assert alert["severity"] == "medium" and alert["meta"] == {"asset_known": True}


def test_unknown_hosts_are_left_alone(engine):
    assert engine.enrich_alert({"dst_ip": "1.1.1.1"}) == {"dst_ip": "1.1.1.1"}
