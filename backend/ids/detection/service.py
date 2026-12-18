import logging
import random
import time
from collections import OrderedDict
from pathlib import Path
from threading import RLock
from typing import Any, Callable, Iterable, Mapping, Optional

import pandas as pd

from backend.core.logs import (
    get_alert_logger,
    get_detection_logger,
    get_error_logger,
    get_performance_logger,
    get_system_logger,
    log_with_extra,
)
from backend.core.paths import ARTIFACTS, DATASETS

from .classifiers import Classifier, load_classifier
from .profiles import PROFILES, AttackProfile
from .scoring import ConfusionMatrix
from .stream import DetectionStream

Detection = dict[str, Any]

RECENT_LIMIT = 2000
LOG_ABOVE_CONFIDENCE = 0.75
ALERT_ABOVE_CONFIDENCE = 0.8
_LOGGED_FIELDS = ("attack_type", "confidence", "severity", "src_ip", "dst_ip", "protocol", "model_type")


class DetectionService:
    def __init__(
        self,
        enrich: Callable[[Detection], Detection] = lambda detection: detection,
        profiles: Mapping[str, AttackProfile] = PROFILES,
        artifacts: Path = ARTIFACTS,
        datasets: Path = DATASETS,
    ):
        self._enrich = enrich
        self._profiles = profiles
        self._artifacts = artifacts
        self._datasets = datasets
        self._matrix = ConfusionMatrix()
        self._classifiers: dict[str, Classifier] = {}
        self._streams: dict[str, DetectionStream] = {}
        self._recent: OrderedDict[str, Detection] = OrderedDict()
        self._lock = RLock()
        self._detection_log = get_detection_logger()
        self._alert_log = get_alert_logger()
        self._system_log = get_system_logger()
        self._performance_log = get_performance_logger()
        self._error_log = get_error_logger()

    def load(self) -> None:
        started = time.perf_counter()
        for profile in self._profiles.values():
            try:
                self._load_profile(profile)
            except Exception:
                self._error_log.exception("Could not load the %s model", profile.key)
        log_with_extra(
            self._performance_log,
            logging.INFO,
            "Detection models ready",
            models_loaded=list(self._classifiers),
            load_time_seconds=time.perf_counter() - started,
        )

    def _load_profile(self, profile: AttackProfile) -> None:
        artifact = next((item for item in profile.artifacts if (self._artifacts / item.path).exists()), None)
        if artifact is None:
            self._system_log.warning("No saved model for %s", profile.key)
            return
        classifier = load_classifier(self._artifacts / artifact.path, artifact.kind)
        dataset_path = self._datasets / profile.dataset
        dataset = pd.read_parquet(dataset_path) if dataset_path.exists() else None
        self.register(profile, classifier, dataset)
        self._system_log.info("Loaded %s model: %s", profile.key, classifier.classes)

    def register(self, profile: AttackProfile, classifier: Classifier, dataset: Optional[pd.DataFrame]) -> None:
        with self._lock:
            self._classifiers[profile.key] = classifier
            if dataset is None:
                self._system_log.warning("No dataset for %s, so it produces no detections", profile.key)
                return
            stream = DetectionStream(profile, classifier, dataset, self._matrix)
            stream.prefetch()
            self._streams[profile.key] = stream

    def generate_detections(self, num_flows: int = 5, attack_types: Optional[Iterable[str]] = None) -> list[Detection]:
        with self._lock:
            wanted = self._streams if attack_types is None else attack_types
            streams = [self._streams[key] for key in wanted if key in self._streams]
            if not streams:
                self._error_log.warning("No detections available for %s", attack_types or "any model")
                return []
            detections = [self._enrich(random.choice(streams).take()) for _ in range(num_flows)]
            self._remember(detections)
        for detection in detections:
            self._log(detection)
        return detections

    def _remember(self, detections: list[Detection]) -> None:
        for detection in detections:
            self._recent[detection["id"]] = detection
        while len(self._recent) > RECENT_LIMIT:
            self._recent.popitem(last=False)

    def find(self, detection_id: str) -> Optional[Detection]:
        with self._lock:
            return self._recent.get(detection_id)

    def recent(self, limit: int) -> list[Detection]:
        with self._lock:
            return list(self._recent.values())[-limit:]

    @property
    def has_models(self) -> bool:
        return bool(self._classifiers)

    def is_loaded(self, key: str) -> bool:
        return key in self._classifiers

    def get_metrics(self) -> dict[str, Any]:
        with self._lock:
            return self._matrix.report()

    def get_model_info(self) -> dict[str, Any]:
        shapes = {key: stream.shape for key, stream in self._streams.items()}
        return {
            "models_loaded": len(self._classifiers),
            "models": {
                key: {"type": model.kind, "classes": model.classes, "num_classes": len(model.classes)}
                for key, model in self._classifiers.items()
            },
            "datasets_loaded": len(shapes),
            "datasets": {key: {"samples": rows, "features": columns} for key, (rows, columns) in shapes.items()},
        }

    def _log(self, detection: Detection) -> None:
        confidence = detection["confidence"]
        if detection["label"] != "ATTACK" or confidence <= LOG_ABOVE_CONFIDENCE:
            return
        details = {name: detection[name] for name in _LOGGED_FIELDS}
        log_with_extra(
            self._detection_log,
            logging.INFO,
            f"Detection: {detection['attack_type']} ({detection['severity']})",
            detection_id=detection["id"],
            **details,
        )
        if confidence > ALERT_ABOVE_CONFIDENCE:
            log_with_extra(
                self._alert_log,
                logging.WARNING,
                f"ALERT: {detection['attack_type']} detected from {detection['src_ip']} to {detection['dst_ip']}",
                alert_id=detection["id"],
                action_taken="logged",
                **details,
            )
