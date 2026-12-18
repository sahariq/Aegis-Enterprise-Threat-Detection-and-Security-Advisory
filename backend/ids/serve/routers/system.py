import platform
from typing import Annotated

from fastapi import APIRouter, Depends

from backend import container
from backend.ids.alerts.sources import current_mode, seed_alerts
from backend.ids.detection.profiles import DOH, MITM_ARP, SYN
from backend.ids.detection.service import DetectionService

router = APIRouter(tags=["system"])

Detections = Annotated[DetectionService, Depends(container.detection_service)]

_ENDPOINTS = [
    "/api/health",
    "/api/alerts",
    "/api/mock/alerts",
    "/api/mock/overview",
    "/api/models/status",
    "/api/detection/live",
    "/api/detection/metrics",
    "/api/detection/info",
    "/api/evaluation/phase1/{attack_type}",
    "/api/evaluation/phase2/{attack_type}",
    "/api/evaluation/phase3/batch",
    "/api/evaluation/summary",
    "/ws/alerts",
    "/ws/detection/live",
]


def loaded_models(detections: Detections) -> dict[str, bool]:
    return {
        "syn": detections.is_loaded(SYN.key),
        "mitm": detections.is_loaded(MITM_ARP.key),
        "doh": detections.is_loaded(DOH.key),
    }


@router.get("/")
def root():
    return {"message": "Aegis IDS mock service running.", "endpoints": _ENDPOINTS}


@router.get("/api/health")
def health():
    return {
        "status": "ok",
        "service": "ids-mock",
        "mode": current_mode(),
        "alerts_loaded": len(seed_alerts()),
    }


@router.get("/api/models/status")
def get_model_status(models: Annotated[dict[str, bool], Depends(loaded_models)]):
    return {f"{name}_loaded": is_loaded for name, is_loaded in models.items()}


@router.get("/api/system/status")
def get_system_status(detections: Detections):
    models = detections.get_model_info()["models"]
    return {
        "models": [
            {"name": name, "type": model["type"], "attacks": model["classes"], "status": "active"}
            for name, model in models.items()
        ],
        "supported_attack_types": list(models),
        "environment": {"gpu_available": False, "device": "cpu", "python_version": platform.python_version()},
        "status": "healthy",
    }
