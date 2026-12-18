import asyncio
import json
import logging
import os
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from secrets import SystemRandom
from typing import Any, AsyncIterator, Iterable

from backend.core.paths import ROOT
from backend.ids.loaders import load_alert_seed
from backend.ids.simulate_flows import random_flow

logger = logging.getLogger(__name__)
_random = SystemRandom()

Alert = dict[str, Any]


class AlertSource(ABC):
    @abstractmethod
    def snapshot(self) -> list[Alert]: ...

    @abstractmethod
    def stream(self) -> AsyncIterator[Alert]: ...


class StaticAlertSource(AlertSource):
    INTERVAL_SECONDS = 1.5

    def __init__(self, alerts: list[Alert]):
        self._alerts = alerts

    def snapshot(self) -> list[Alert]:
        return list(self._alerts)

    async def stream(self) -> AsyncIterator[Alert]:
        if not self._alerts:
            yield {"info": "no alerts found"}
        for alert in self._alerts:
            yield {**alert, "timestamp": datetime.now(timezone.utc).isoformat()}
            await asyncio.sleep(self.INTERVAL_SECONDS)


class DemoAlertSource(AlertSource):
    def snapshot(self) -> list[Alert]:
        return [random_flow()]

    async def stream(self) -> AsyncIterator[Alert]:
        while True:
            yield random_flow()
            await asyncio.sleep(_random.uniform(1.0, 2.5))


class LiveAlertSource(AlertSource):
    """Reads the JSON-lines file written by live_capture.py."""

    SNAPSHOT_SIZE = 50
    POLL_SECONDS = 0.5

    def __init__(self, path: Path):
        self._path = path

    def snapshot(self) -> list[Alert]:
        if not self._path.exists():
            return []
        return self._parse(self._path.read_bytes().splitlines()[-self.SNAPSHOT_SIZE :])

    async def stream(self) -> AsyncIterator[Alert]:
        position = 0
        while True:
            lines, position = await asyncio.to_thread(self._read_from, position)
            for alert in self._parse(lines):
                yield alert
            await asyncio.sleep(self.POLL_SECONDS)

    def _read_from(self, position: int) -> tuple[list[bytes], int]:
        if not self._path.exists():
            return [], 0
        if self._path.stat().st_size < position:
            position = 0
        with self._path.open("rb") as file:
            file.seek(position)
            chunk = file.read()
        complete = chunk[: chunk.rfind(b"\n") + 1]
        return complete.splitlines(), position + len(complete)

    @staticmethod
    def _parse(lines: Iterable[bytes]) -> list[Alert]:
        alerts = []
        for line in filter(None, map(bytes.strip, lines)):
            try:
                alerts.append(json.loads(line))
            except ValueError:
                logger.warning("Skipped a malformed line in the live alerts file")
        return alerts


def current_mode() -> str:
    return os.getenv("MODE", "static").lower()


@lru_cache
def seed_alerts() -> list[Alert]:
    return load_alert_seed() or []


def _live_alerts_path() -> Path:
    configured = os.getenv("LIVE_ALERTS_FILE")
    if configured:
        return Path(configured).expanduser().resolve()
    candidates = [folder / "live_alerts.json" for folder in (Path.cwd(), ROOT, ROOT / "backend")]
    return next((path for path in candidates if path.exists()), candidates[0])


def configured_source() -> AlertSource:
    match current_mode():
        case "demo":
            return DemoAlertSource()
        case "live":
            return LiveAlertSource(_live_alerts_path())
        case _:
            return StaticAlertSource(seed_alerts())
