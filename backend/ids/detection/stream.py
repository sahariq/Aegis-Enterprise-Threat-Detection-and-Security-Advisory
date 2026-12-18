import random
from collections import deque
from datetime import datetime
from itertools import count
from typing import Any

import pandas as pd

from backend.core.clock import utc_now

from .classifiers import Classifier
from .profiles import AttackProfile
from .scoring import ConfusionMatrix, severity_for

BATCH_SIZE = 300
REFILL_BELOW = 100
_NON_FEATURE_COLUMNS = ["label", "is_malicious"]


class DetectionStream:
    """Replays a test dataset through one model, scoring flows in batches ahead of demand."""

    def __init__(self, profile: AttackProfile, classifier: Classifier, dataset: pd.DataFrame, matrix: ConfusionMatrix):
        self._profile = profile
        self._classifier = classifier
        self._features = dataset.drop(columns=_NON_FEATURE_COLUMNS, errors="ignore")
        self._labels = dataset["label"].astype(str)
        self._matrix = matrix
        self._cursor = 0
        self._sequence = count()
        self._ready: deque[dict[str, Any]] = deque()

    @property
    def shape(self) -> tuple[int, int]:
        return self._features.shape

    def take(self) -> dict[str, Any]:
        self.prefetch()
        detection = self._ready.popleft()
        detection["timestamp"] = utc_now()
        return detection

    def prefetch(self) -> None:
        if len(self._ready) < REFILL_BELOW:
            self._ready.extend(self._score_batch())

    def _score_batch(self) -> list[dict[str, Any]]:
        size = len(self._features)
        rows = [(self._cursor + offset) % size for offset in range(BATCH_SIZE)]
        self._cursor = (self._cursor + BATCH_SIZE) % size
        batch_id = int(datetime.now().timestamp())

        detections = []
        predictions = self._classifier.classify(self._features.iloc[rows].values)
        for row, prediction in zip(rows, predictions, strict=True):
            is_attack = not self._profile.is_benign(prediction.label)
            self._matrix.record(is_attack, not self._profile.is_benign(self._labels.iloc[row]))
            detection_id = f"{self._profile.key}_{row}_{batch_id}_{next(self._sequence)}"
            detections.append(self._describe(detection_id, *prediction, is_attack))
        return detections

    def _describe(self, detection_id: str, label: str, confidence: float, is_attack: bool) -> dict[str, Any]:
        traffic = self._profile.traffic_for(label)
        source, destination = traffic.addresses()
        return {
            "id": detection_id,
            "src_ip": source,
            "dst_ip": destination,
            "source_ip": source,
            "destination_ip": destination,
            "src_port": random.randint(1024, 65535),
            "dst_port": random.randint(*self._profile.destination_ports),
            "protocol": traffic.protocol,
            "attack_type": self._profile.display_label(label),
            "severity": severity_for(is_attack, confidence),
            "phase": "detection",
            "score": confidence,
            "confidence": confidence,
            "label": "ATTACK" if is_attack else "BENIGN",
            "model_type": self._profile.key,
        }
