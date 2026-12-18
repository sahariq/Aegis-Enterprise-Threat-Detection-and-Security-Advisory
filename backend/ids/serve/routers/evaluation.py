import logging
from contextlib import contextmanager
from datetime import datetime
from typing import Annotated, Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query

from backend import container
from backend.core.paths import ARTIFACTS, DATASETS
from backend.ids.detection.profiles import DOH, MITM_ARP, SYN, AttackProfile
from backend.ids.detection.service import DetectionService

from .detection import requested_types
from .system import loaded_models

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/evaluation", tags=["evaluation"])

_EVALUATED = {profile.key: profile for profile in (SYN, MITM_ARP, DOH)}
_SCENARIOS = {
    "all_benign": "scenario1_all_benign",
    "pure_attack": "scenario2_pure_attack",
    "mixed_timeline": "scenario3_mixed_timeline",
    "stealth_slow": "scenario4_stealth_slow",
}


def _profile(attack_type: str) -> AttackProfile:
    if attack_type not in _EVALUATED:
        raise HTTPException(status_code=400, detail=f"Invalid attack type. Must be one of: {list(_EVALUATED)}")
    return _EVALUATED[attack_type]


Profile = Annotated[AttackProfile, Depends(_profile)]


@contextmanager
def _reporting_failure():
    try:
        yield
    except Exception as exc:
        logger.exception("Evaluation failed")
        raise HTTPException(status_code=500, detail="Evaluation failed") from exc


def _inputs(profile: AttackProfile, phase: str) -> dict[str, str]:
    return {
        "model_path": str(ARTIFACTS / profile.artifacts[0].path),
        "test_data_path": str(DATASETS / profile.dataset),
        "output_dir": f"evaluation/results/{phase}_{profile.key}",
    }


def _respond(phase: int, attack_type: str, results: Any, **details: Any) -> dict[str, Any]:
    return {
        "phase": phase,
        "attack_type": attack_type,
        **details,
        "results": results,
        "timestamp": datetime.now().isoformat(),
    }


@router.get("/phase1/{attack_type}")
def run_phase1_evaluation(profile: Profile):
    with _reporting_failure():
        from evaluation.phase1_dataset_evaluation import Phase1DatasetEvaluator

        results = Phase1DatasetEvaluator(**_inputs(profile, "phase1")).evaluate_full_dataset()
    return _respond(1, profile.key, results)


@router.get("/phase2/{attack_type}")
def run_phase2_evaluation(profile: Profile, scenario: Optional[str] = Query(None, description=", ".join(_SCENARIOS))):
    if scenario and scenario not in _SCENARIOS:
        raise HTTPException(status_code=400, detail="Invalid scenario")
    with _reporting_failure():
        from evaluation.phase2_scenario_evaluation import Phase2ScenarioEvaluator

        evaluator = Phase2ScenarioEvaluator(**_inputs(profile, "phase2"))
        if scenario:
            return _respond(2, profile.key, getattr(evaluator, _SCENARIOS[scenario])(), scenario=scenario)
        return _respond(2, profile.key, evaluator.run_all_scenarios())


@router.get("/phase3/batch")
def run_phase3_batch_test(
    detections: Annotated[DetectionService, Depends(container.detection_service)],
    attack_type: str = Query(..., description="Attack type: Syn, mitm_arp, doh, kitsune or all"),
    batch_size: int = Query(100, ge=1, le=1000, description="Number of flows to process"),
    test_type: str = Query("mixed", description="Test type: benign, attack, or mixed"),
):
    found = detections.generate_detections(batch_size, requested_types(attack_type))
    attacks = sum(detection["label"] == "ATTACK" for detection in found)
    results = {
        "total_processed": len(found),
        "attacks_detected": attacks,
        "benign_classified": len(found) - attacks,
        "detection_rate": attacks / len(found) if found else 0,
        "detections": found,
        "metrics": detections.get_metrics(),
    }
    return _respond(3, attack_type, results, test_type=test_type, batch_size=batch_size)


@router.get("/summary")
def get_evaluation_summary(models: Annotated[dict[str, bool], Depends(loaded_models)]):
    return {
        "phases": {
            "phase1": {
                "name": "Dataset-Level Evaluation",
                "description": "Classic ML metrics on test dataset",
                "metrics": ["accuracy", "precision", "recall", "F1", "confusion_matrix", "ROC-AUC"],
                "endpoint": "/api/evaluation/phase1/{attack_type}",
            },
            "phase2": {
                "name": "Scenario-Based Evaluation",
                "description": "Realistic traffic sequences over time",
                "scenarios": list(_SCENARIOS),
                "endpoint": "/api/evaluation/phase2/{attack_type}",
            },
            "phase3": {
                "name": "System-Level Evaluation",
                "description": "End-to-end backend performance testing",
                "tests": ["benign_batch", "attack_batch", "mixed_batch", "performance"],
                "endpoint": "/api/evaluation/phase3/batch",
            },
        },
        "attack_types": [*_EVALUATED, "all"],
        "models_loaded": models,
    }
