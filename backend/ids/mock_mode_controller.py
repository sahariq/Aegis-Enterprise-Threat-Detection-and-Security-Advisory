import logging
import threading
from secrets import SystemRandom
from typing import Any, Optional

from backend.ids.mock_alert_generator import MockAlertGenerator, get_alert_generator
from backend.ids.mock_traffic_generator import get_mock_provider

logger = logging.getLogger(__name__)
_random = SystemRandom()

_METRIC_RANGES = {"cpu_usage": (20, 60), "memory_gb": (0.8, 1.5), "throughput_mbps": (2, 10)}


class AgentSimulator:
    """Invents the health figures of a monitoring agent, once a second."""

    def __init__(self) -> None:
        self._metrics: dict[str, Any] = {
            "heartbeat_seconds": 0,
            "cpu_usage": 30,
            "memory_gb": 1.0,
            "throughput_mbps": 5.0,
        }
        self._stopped = threading.Event()

    def start(self) -> None:
        self._stopped = threading.Event()
        threading.Thread(target=self._run, args=(self._stopped,), daemon=True).start()

    def stop(self) -> None:
        self._stopped.set()

    def _run(self, stopped: threading.Event) -> None:
        while not stopped.wait(1):
            figures = {name: _random.uniform(*limits) for name, limits in _METRIC_RANGES.items()}
            self._metrics = {"heartbeat_seconds": (self._metrics["heartbeat_seconds"] + 1) % 60, **figures}

    def metrics(self) -> dict[str, Any]:
        return dict(self._metrics)


class MockModeController:
    def __init__(self) -> None:
        self._enabled = False
        self._agent = AgentSimulator()
        self._alerts: Optional[MockAlertGenerator] = None

    def enable_mock_mode(self) -> None:
        if self._enabled:
            return
        self._alerts = get_alert_generator()
        self._agent.start()
        get_mock_provider().start_stream(self._process)
        self._enabled = True
        logger.info("Mock mode enabled")

    def disable_mock_mode(self) -> None:
        if not self._enabled:
            return
        get_mock_provider().stop_stream()
        self._agent.stop()
        self._enabled = False
        logger.info("Mock mode disabled")

    def _process(self, packet: Any) -> None:
        self._alerts.process_packet(packet.to_dict())

    def get_status(self) -> dict[str, Any]:
        return {
            "is_mock_mode": self._enabled,
            "agent_metrics": self._agent.metrics() if self._enabled else None,
            "alert_stats": self._alerts.get_alert_stats() if self._alerts else None,
        }

    def get_recent_alerts(self, limit: int = 50) -> list[dict[str, Any]]:
        return self._alerts.get_recent_alerts(limit) if self._alerts else []

    def clear_alerts(self) -> None:
        if self._alerts:
            self._alerts.clear_alerts()
