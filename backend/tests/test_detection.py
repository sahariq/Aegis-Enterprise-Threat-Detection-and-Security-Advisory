import numpy as np
import pandas as pd
import pytest

from backend.ids.detection.classifiers import Prediction, TwoStageClassifier
from backend.ids.detection.explanations import explain_detection
from backend.ids.detection.profiles import DOH, KITSUNE, MITM_ARP, SYN
from backend.ids.detection.scoring import ConfusionMatrix, severity_for
from backend.ids.detection.service import DetectionService


class FakeClassifier:
    kind = "fake"
    classes = ["BENIGN", "DDoS_SYN"]

    def classify(self, flows):
        return [Prediction("DDoS_SYN" if row[0] else "BENIGN", 0.96) for row in flows]


@pytest.fixture
def service():
    detection = DetectionService()
    dataset = pd.DataFrame({"f": [1, 0, 1], "label": ["DDoS_SYN", "BENIGN", "BENIGN"]})
    detection.register(SYN, FakeClassifier(), dataset)
    return detection


@pytest.mark.parametrize(
    "profile, label, is_benign, shown",
    [
        (SYN, "BENIGN", True, "BENIGN"),
        (SYN, "DDoS_SYN", False, "DDoS_SYN"),
        (MITM_ARP, "MITM", False, "MITM + Sniffing"),
        (DOH, "NonDoH", True, "NonDoH"),
        (DOH, "Benign-DoH", True, "Benign-DoH"),
        (DOH, "Malicious-DoH", False, "DoH_Malicious_Tunnel"),
        (KITSUNE, "Benign", True, "Benign"),
        (KITSUNE, "OS_Scan", False, "OS_Fingerprint_Scan"),
    ],
)
def test_profiles(profile, label, is_benign, shown):
    assert profile.is_benign(label) is is_benign
    assert profile.display_label(label) == shown


def test_address_templates():
    source, destination = DOH.traffic.addresses()
    assert source.startswith("10.0.")
    assert 1 <= int(destination.split(".")[2]) <= 8


@pytest.mark.parametrize("confidence, severity", [(0.96, "critical"), (0.95, "high"), (0.8, "medium"), (0.75, "low")])
def test_severity(confidence, severity):
    assert severity_for(True, confidence) == severity
    assert severity_for(False, confidence) == "low"


def test_confusion_matrix():
    matrix = ConfusionMatrix()
    assert matrix.report()["accuracy"] == 0
    for predicted, actual in [(True, True), (True, False), (False, False), (False, True)]:
        matrix.record(predicted, actual)
    report = matrix.report()
    assert report["confusion_matrix"] == {"tp": 1, "fp": 1, "tn": 1, "fn": 1}
    assert report["accuracy"] == report["precision"] == report["recall"] == report["f1_score"] == 0.5


def test_generates_every_requested_detection(service):
    detections = service.generate_detections(1000)
    assert len(detections) == len({item["id"] for item in detections}) == 1000
    assert {item["label"] for item in detections} == {"ATTACK", "BENIGN"}
    assert service.generate_detections(5, ["unknown"]) == []


def test_recent_detections_can_be_found(service):
    detection = service.generate_detections(1)[0]
    assert service.find(detection["id"]) is detection
    assert service.recent(5) == [detection]
    assert detection["timestamp"].endswith("+00:00")
    assert service.find("nope") is None


def test_one_broken_model_does_not_stop_the_others(tmp_path):
    (tmp_path / "Syn").mkdir()
    (tmp_path / "Syn" / "xgb_baseline.joblib").write_bytes(b"broken")
    service = DetectionService(artifacts=tmp_path, datasets=tmp_path)
    service.load()
    assert not service.has_models


def test_two_stage_confidence_comes_from_the_deciding_stage():
    class Model:
        label_encoder = type("Encoder", (), {"classes_": np.array(["ARP_MitM", "OS_Scan"])})

        def predict(self, flows):
            return np.array([0, 1]), np.array(["Benign", "OS_Scan"], dtype=object)

        def predict_proba(self, flows):
            return np.array([[0.9, 0.1], [0.2, 0.8]]), np.array([[0, 0], [0.3, 0.7]])

    assert TwoStageClassifier(Model(), "k").classify(np.zeros((2, 1))) == [("Benign", 0.9), ("OS_Scan", 0.7)]


@pytest.mark.parametrize("detection_id", ["Syn_1", "mitm_arp_1", "doh_1"])
def test_explanations_use_the_recorded_example(detection_id):
    explanation = explain_detection(detection_id)
    assert len(explanation["feature_importance"]) > 20
    assert "most influential feature" in explanation["explanation"]


def test_models_without_an_example_get_no_made_up_values():
    assert explain_detection("kitsune_1")["feature_importance"] == {}
