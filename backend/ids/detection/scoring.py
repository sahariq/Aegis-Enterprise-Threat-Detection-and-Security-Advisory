from dataclasses import asdict, dataclass
from typing import Any

_SEVERITY_FLOORS = ((0.95, "critical"), (0.85, "high"), (0.75, "medium"))


def severity_for(is_attack: bool, confidence: float) -> str:
    if is_attack:
        for floor, severity in _SEVERITY_FLOORS:
            if confidence > floor:
                return severity
    return "low"


def _ratio(part: float, whole: float) -> float:
    return part / whole if whole else 0.0


@dataclass
class ConfusionMatrix:
    tp: int = 0
    fp: int = 0
    tn: int = 0
    fn: int = 0

    def record(self, predicted_attack: bool, actual_attack: bool) -> None:
        if predicted_attack:
            self.tp += actual_attack
            self.fp += not actual_attack
        else:
            self.fn += actual_attack
            self.tn += not actual_attack

    def report(self) -> dict[str, Any]:
        total = self.tp + self.fp + self.tn + self.fn
        precision = _ratio(self.tp, self.tp + self.fp)
        recall = _ratio(self.tp, self.tp + self.fn)
        return {
            "accuracy": round(_ratio(self.tp + self.tn, total), 4),
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1_score": round(_ratio(2 * precision * recall, precision + recall), 4),
            "total_predictions": total,
            "confusion_matrix": asdict(self),
            "true_positives": self.tp,
            "false_positives": self.fp,
            "true_negatives": self.tn,
            "false_negatives": self.fn,
        }
