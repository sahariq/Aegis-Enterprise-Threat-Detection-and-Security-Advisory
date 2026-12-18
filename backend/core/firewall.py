import logging
import os
import subprocess
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Literal, Sequence

logger = logging.getLogger(__name__)

COMMAND_TIMEOUT_SECONDS = 5

Command = Sequence[str]


@dataclass(frozen=True)
class FirewallOutcome:
    state: Literal["disabled", "dry_run", "applied", "failed"]
    message: str

    @property
    def applied(self) -> bool:
        return self.state == "applied"


class Firewall(ABC):
    @abstractmethod
    def apply(self, alternatives: Sequence[Command]) -> FirewallOutcome:
        """Apply the first command that works on this machine."""


class DisabledFirewall(Firewall):
    def apply(self, alternatives: Sequence[Command]) -> FirewallOutcome:
        return FirewallOutcome("disabled", "Firewall integration disabled (IDS_FIREWALL_MODE=disabled)")


class DryRunFirewall(Firewall):
    def apply(self, alternatives: Sequence[Command]) -> FirewallOutcome:
        return FirewallOutcome("dry_run", "Firewall dry-run mode active (IDS_FIREWALL_MODE=dry-run)")


class EnforcingFirewall(Firewall):
    def apply(self, alternatives: Sequence[Command]) -> FirewallOutcome:
        failures = []
        for command in alternatives:
            tool = command[0]
            try:
                subprocess.run(command, check=True, capture_output=True, text=True, timeout=COMMAND_TIMEOUT_SECONDS)
                logger.info("Firewall rule applied: %s", " ".join(command))
                return FirewallOutcome("applied", f"Firewall rule applied via {tool}")
            except FileNotFoundError:
                failures.append(f"{tool} not found")
            except subprocess.TimeoutExpired:
                failures.append(f"{tool} timed out")
            except subprocess.CalledProcessError as exc:
                failures.append(f"{tool} failed: {(exc.stderr or '').strip() or exc.returncode}")
        details = "; ".join(failures) or "unknown firewall error"
        logger.error("Firewall command failed: %s", details)
        return FirewallOutcome("failed", f"Firewall command failed ({details})")


_MODES: dict[str, type[Firewall]] = {
    "disabled": DisabledFirewall,
    "dry-run": DryRunFirewall,
    "enforce": EnforcingFirewall,
}


def configured_firewall() -> Firewall:
    mode = os.getenv("IDS_FIREWALL_MODE", "dry-run").strip().lower()
    return _MODES.get(mode, DryRunFirewall)()


def block_source_commands(ip: str) -> list[Command]:
    return [
        ["nft", "add", "rule", "inet", "filter", "input", "ip", "saddr", ip, "drop"],
        ["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"],
    ]
