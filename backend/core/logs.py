import json
import logging
from functools import partial
from logging.handlers import RotatingFileHandler
from typing import Any

from backend.auth import data_dir

MAX_BYTES = 10 * 1024 * 1024
BACKUP_COUNT = 5

_READABLE = logging.Formatter("%(asctime)s - %(name)s - %(levelname)s - %(message)s", "%Y-%m-%d %H:%M:%S")


class StructuredFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        entry = {
            "timestamp": self.formatTime(record, "%Y-%m-%dT%H:%M:%S%z"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "module": record.module,
            "function": record.funcName,
            "line": record.lineno,
            **getattr(record, "extra_data", {}),
        }
        if record.exc_info:
            entry["exception"] = self.formatException(record.exc_info)
        return json.dumps(entry, default=str)


def _logger(name: str, filename: str, structured: bool = True) -> logging.Logger:
    logger = logging.getLogger(name)
    if logger.handlers:
        return logger
    directory = data_dir() / "logs"
    directory.mkdir(parents=True, exist_ok=True)
    file_handler = RotatingFileHandler(
        directory / filename, maxBytes=MAX_BYTES, backupCount=BACKUP_COUNT, encoding="utf-8"
    )
    file_handler.setFormatter(StructuredFormatter() if structured else _READABLE)
    console_handler = logging.StreamHandler()
    console_handler.setFormatter(_READABLE)
    logger.setLevel(logging.INFO)
    logger.addHandler(file_handler)
    logger.addHandler(console_handler)
    logger.propagate = False
    return logger


get_detection_logger = partial(_logger, "aegis.detection", "detections.log")
get_alert_logger = partial(_logger, "aegis.alerts", "alerts.log")
get_system_logger = partial(_logger, "aegis.system", "system.log", structured=False)
get_performance_logger = partial(_logger, "aegis.performance", "performance.log")
get_audit_logger = partial(_logger, "aegis.audit", "audit.log")
get_error_logger = partial(_logger, "aegis.error", "errors.log")


def log_with_extra(logger: logging.Logger, level: int, message: str, **details: Any) -> None:
    logger.log(level, message, extra={"extra_data": details}, stacklevel=2)
