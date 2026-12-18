import json
import logging
import os
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock
from typing import Any, Iterable, Optional
from uuid import uuid4

from backend.auth import data_dir

from .fields import source_ip

logger = logging.getLogger(__name__)

Record = dict[str, Any]

MAX_FEEDBACK = 5000
MAX_ACTIONS = 2000


def _state_file() -> Path:
    configured = os.getenv("IDS_ACTIONS_STATE_FILE")
    return Path(configured) if configured else data_dir() / "ids_runtime_actions.json"


def new_record(prefix: str, **fields: Any) -> Record:
    return {"id": f"{prefix}-{uuid4()}", "timestamp": datetime.now(timezone.utc).isoformat(), **fields}


class MitigationRepository:
    """Blocked addresses, analyst feedback and the action history, kept in one JSON file."""

    def __init__(self, path: Optional[Path] = None):
        self._path = path or _state_file()
        self._lock = RLock()
        self._blocked: set[str] = set()
        self._feedback: deque[Record] = deque(maxlen=MAX_FEEDBACK)
        self._actions: deque[Record] = deque(maxlen=MAX_ACTIONS)
        self._load()

    def block(self, ip: str) -> bool:
        """Return False if the address was already blocked."""
        with self._lock:
            is_new = ip not in self._blocked
            self._blocked.add(ip)
            return is_new

    def add_action(self, action: Record) -> None:
        with self._lock:
            self._actions.append(action)
            self._save()

    def add_feedback(self, feedback: Record, action: Record) -> None:
        with self._lock:
            self._feedback.append(feedback)
            self.add_action(action)

    def blocked_ips(self) -> list[str]:
        with self._lock:
            return sorted(self._blocked)

    def feedback_count(self) -> int:
        return len(self._feedback)

    def recent_feedback(self, limit: int) -> list[Record]:
        with self._lock:
            return list(self._feedback)[-limit:]

    def recent_actions(self, limit: int) -> list[Record]:
        with self._lock:
            return list(self._actions)[-limit:][::-1]

    def without_blocked(self, alerts: Iterable[Record]) -> list[Record]:
        with self._lock:
            return [alert for alert in alerts if source_ip(alert) not in self._blocked]

    def _load(self) -> None:
        if not self._path.exists():
            return
        try:
            state = json.loads(self._path.read_text(encoding="utf-8"))
            self._blocked.update(state.get("blocked_ips", []))
            self._feedback.extend(state.get("false_positive_feedback", []))
            self._actions.extend(state.get("mitigation_actions", []))
        except (OSError, ValueError, AttributeError, TypeError):
            logger.exception("Could not read the saved IDS actions in %s", self._path)

    def _save(self) -> None:
        state = {
            "version": 1,
            "saved_at": datetime.now(timezone.utc).isoformat(),
            "blocked_ips": sorted(self._blocked),
            "false_positive_feedback": list(self._feedback),
            "mitigation_actions": list(self._actions),
        }
        temporary = self._path.with_suffix(self._path.suffix + ".tmp")
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            temporary.write_text(json.dumps(state, indent=2), encoding="utf-8")
            temporary.replace(self._path)
        except OSError:
            logger.exception("Could not save the IDS actions to %s", self._path)
