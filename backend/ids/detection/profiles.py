"""Everything that differs between attack models. Add a model by adding a profile."""

import random
from dataclasses import dataclass, field
from typing import Mapping


@dataclass(frozen=True)
class Artifact:
    path: str
    kind: str


@dataclass(frozen=True)
class TrafficPattern:
    """Addresses use `*` for any host octet and `low-high` for a range."""

    protocol: str
    source: str
    destination: str
    attack_label: str = "{label}"

    @staticmethod
    def _address(template: str) -> str:
        octets = []
        for octet in template.split("."):
            low, _, high = ("1-254" if octet == "*" else octet).partition("-")
            octets.append(str(random.randint(int(low), int(high or low))))
        return ".".join(octets)

    def addresses(self) -> tuple[str, str]:
        return self._address(self.source), self._address(self.destination)


@dataclass(frozen=True)
class AttackProfile:
    key: str
    artifacts: tuple[Artifact, ...]
    dataset: str
    traffic: TrafficPattern
    traffic_by_label: Mapping[str, TrafficPattern] = field(default_factory=dict)
    benign_aliases: frozenset[str] = frozenset()
    destination_ports: tuple[int, int] = (1024, 65535)

    def is_benign(self, label: str) -> bool:
        return "benign" in label.lower() or label in self.benign_aliases

    def traffic_for(self, label: str) -> TrafficPattern:
        return self.traffic_by_label.get(label, self.traffic)

    def display_label(self, label: str) -> str:
        return label if self.is_benign(label) else self.traffic_for(label).attack_label.format(label=label)


SYN = AttackProfile(
    key="Syn",
    artifacts=(Artifact("Syn/xgb_baseline.joblib", "xgboost"),),
    dataset="Syn/test.parquet",
    traffic=TrafficPattern("TCP", "192.168.*.*", "10.0.*.*"),
    destination_ports=(1, 1024),
)

MITM_ARP = AttackProfile(
    key="mitm_arp",
    artifacts=(Artifact("mitm_arp/xgb_baseline.joblib", "xgboost"),),
    dataset="mitm_arp/test.parquet",
    traffic=TrafficPattern("ARP", "192.168.1.*", "192.168.1.*", "{label} + Sniffing"),
)

DOH = AttackProfile(
    key="doh",
    artifacts=(Artifact("DoH/stacked_rf_model.joblib", "stacked_rf"),),
    dataset="DoH/test.parquet",
    traffic=TrafficPattern("DNS", "10.0.*.*", "8.8.1-8.*", "DoH_Malicious_Tunnel"),
    benign_aliases=frozenset({"NonDoH"}),
)

KITSUNE = AttackProfile(
    key="kitsune",
    artifacts=(
        Artifact("Kitsune/stacked_kitsune.joblib", "stacked_binary_multiclass"),
        Artifact("Kitsune/xgb_kitsune.joblib", "xgboost_multiclass"),
    ),
    dataset="Kitsune/test.parquet",
    traffic=TrafficPattern("TCP", "192.168.*.*", "10.0.*.*"),
    traffic_by_label={
        "ARP_MitM": TrafficPattern("ARP", "192.168.1.*", "192.168.1.*", "MITM_ARP_Kitsune"),
        "SSL_Renegotiation": TrafficPattern("TLS", "10.*.*.*", "172.16.*.*", "SSL_Renegotiation_Attack"),
        "OS_Scan": TrafficPattern("ICMP/TCP", "10.*.*.*", "192.168.*.*", "OS_Fingerprint_Scan"),
    },
)

PROFILES: dict[str, AttackProfile] = {profile.key: profile for profile in (SYN, MITM_ARP, DOH, KITSUNE)}
