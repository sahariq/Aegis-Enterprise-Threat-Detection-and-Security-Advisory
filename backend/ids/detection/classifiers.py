import sys
import warnings
from pathlib import Path
from typing import Any, NamedTuple, Protocol

import joblib
import numpy as np

from backend.ids.models import kitsune_model
from backend.ids.models.kitsune_model import KitsuneStackedModel

warnings.filterwarnings("ignore", message="X has feature names")

# The saved Kitsune model refers to its class by the module names used during training.
sys.modules.setdefault("kitsune_model", kitsune_model)
sys.modules["__main__"].KitsuneStackedModel = KitsuneStackedModel


class Prediction(NamedTuple):
    label: str
    confidence: float


class Classifier(Protocol):
    kind: str
    classes: list[str]

    def classify(self, flows: np.ndarray) -> list[Prediction]: ...


class SingleStageClassifier:
    def __init__(self, bundle: dict[str, Any], kind: str):
        self.kind = kind
        self.classes = bundle["label_encoder"].classes_.tolist()
        self._model = bundle["model"]

    def classify(self, flows: np.ndarray) -> list[Prediction]:
        labels = (self.classes[int(code)] for code in self._model.predict(flows))
        confidences = self._model.predict_proba(flows).max(axis=1)
        return [Prediction(label, float(confidence)) for label, confidence in zip(labels, confidences)]


class TwoStageClassifier:
    """Stage one separates benign from malicious; stage two names the attack."""

    def __init__(self, model: KitsuneStackedModel, kind: str):
        self.kind = kind
        self.classes = model.label_encoder.classes_.tolist()
        self._model = model

    def classify(self, flows: np.ndarray) -> list[Prediction]:
        is_malicious, labels = self._model.predict(flows)
        benign_stage, attack_stage = self._model.predict_proba(flows)
        confidences = np.where(is_malicious == 0, benign_stage[:, 0], attack_stage.max(axis=1))
        return [Prediction(str(label), float(confidence)) for label, confidence in zip(labels, confidences)]


def load_classifier(path: Path, kind: str) -> Classifier:
    saved = joblib.load(path)
    adapter = TwoStageClassifier if isinstance(saved, KitsuneStackedModel) else SingleStageClassifier
    return adapter(saved, kind)
