"""Serves the SHAP example recorded for each model; values are not computed per detection."""

import json
from functools import lru_cache
from typing import Any, NamedTuple, Optional

from backend.core.paths import SEED


class RecordedExample(NamedTuple):
    prefixes: tuple[str, ...]
    filename: str
    model_name: str


_EXAMPLES = (
    RecordedExample(("syn_",), "shap_syn_example.json", "SYN Flood Detection (XGBoost + Ensemble)"),
    RecordedExample(("mitm_",), "shap_mitm_arp_example.json", "MITM ARP Spoofing Detection (XGBoost + CNN-LSTM)"),
    RecordedExample(("doh_", "dns_"), "shap_doh_example.json", "DoH Detection — Balanced Stacked RF (3-class)"),
)


@lru_cache
def _read(filename: str) -> tuple[dict[str, float], float]:
    example = json.loads((SEED / filename).read_text(encoding="utf-8"))
    if "predicted_class" in example:
        chosen = example["predicted_class"]
        names, values = example["feature_names"], example["shap_values"][chosen]
        base_value = example["base_values"][chosen]
    else:
        names, values, base_value = example["features"], example["shap_values"], example["base_value"]
    return dict(zip(names, values, strict=False)), base_value


def _narrative(importance: dict[str, float]) -> str:
    top = sorted(importance.items(), key=lambda item: abs(item[1]), reverse=True)[:5]
    (first, first_value), (second, second_value) = top[:2]
    return (
        f"This detection was classified based on {len(top)} key features. "
        f"The most influential feature was '{first}' with a SHAP value of {first_value:.4f}, "
        f"followed by '{second}' ({second_value:.4f}). "
        "Positive SHAP values push the prediction towards 'ATTACK', "
        "while negative values indicate 'BENIGN' characteristics."
    )


def _find(detection_id: str) -> Optional[RecordedExample]:
    return next((item for item in _EXAMPLES if detection_id.lower().startswith(item.prefixes)), None)


def explain_detection(detection_id: str) -> dict[str, Any]:
    example = _find(detection_id)
    importance, base_value = _read(example.filename) if example else ({}, 0.5)
    return {
        "detection_id": detection_id,
        "method": "shap_tree",
        "feature_importance": importance,
        "explanation": _narrative(importance) if importance else "No SHAP values are available for this model.",
        "model_used": example.model_name if example else "Aegis IDS Ensemble",
        "base_value": base_value,
    }
