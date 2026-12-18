from collections import Counter
from datetime import datetime, timedelta, timezone
from threading import Lock
from time import monotonic
from typing import Annotated, Any, Optional

from fastapi import APIRouter, Depends, Query, WebSocket

from backend import container
from backend.core.clock import utc_now
from backend.ids.analytics.history import AlertHistory
from backend.ids.detection.explanations import explain_detection
from backend.ids.detection.service import DetectionService
from backend.ids.serve.streaming import live_detections, stream_alerts

router = APIRouter(tags=["detection"])

Detections = Annotated[DetectionService, Depends(container.detection_service)]

OVERVIEW_SECONDS = 60
OVERVIEW_SAMPLE = 30

_overview_lock = Lock()
_overview: dict[str, Any] = {"expires": 0.0, "data": None}


def requested_types(attack_type: Optional[str]) -> Optional[list[str]]:
    return None if not attack_type or attack_type.lower() == "all" else [attack_type]


@router.get("/api/detection/live")
def get_live_detections(
    detections: Detections,
    history: Annotated[AlertHistory, Depends(container.alert_history)],
    n: int = Query(10, ge=1, le=1000, description="Number of detections to generate"),
    attack_type: Optional[str] = Query(None, description="Syn, mitm_arp, doh, kitsune or all"),
):
    found = detections.generate_detections(n, requested_types(attack_type))
    for detection in found:
        history.record(detection)
    return {
        "detections": found,
        "count": len(found),
        "metrics": detections.get_metrics(),
        "timestamp": utc_now(),
    }


@router.get("/api/detection/metrics")
def get_detection_metrics(detections: Detections):
    return detections.get_metrics()


@router.get("/api/detection/info")
def get_detection_info(detections: Detections):
    return detections.get_model_info()


@router.get("/api/metrics/overview")
def get_metrics_overview(detections: Detections):
    with _overview_lock:
        if _overview["data"] is None or monotonic() >= _overview["expires"]:
            _overview.update(data=_build_overview(detections), expires=monotonic() + OVERVIEW_SECONDS)
        return _overview["data"]


def _build_overview(detections: DetectionService) -> dict[str, Any]:
    sample = detections.generate_detections(OVERVIEW_SAMPLE)
    metrics = detections.get_metrics()
    severities = Counter(detection["severity"] for detection in sample)
    now = datetime.now(timezone.utc)
    return {
        "time_range": {"from": (now - timedelta(minutes=5)).isoformat(), "to": now.isoformat()},
        "total_detections": metrics["total_predictions"],
        "total_alerts": sum(detection["label"] == "ATTACK" for detection in sample),
        "detection_rate": metrics["accuracy"],
        "total_flows": metrics["total_predictions"],
        "attack_counts": Counter(detection["attack_type"] for detection in sample),
        "severity_counts": {name: severities[name] for name in ("low", "medium", "high", "critical")},
        "last_updated": now.isoformat(),
        "models_active": detections.get_model_info()["models_loaded"],
        "performance": {name: metrics[name] for name in ("accuracy", "precision", "recall", "f1_score")},
        "cached": False,
    }


@router.get("/api/explainability/{detection_id}")
def get_explainability(detection_id: str):
    return explain_detection(detection_id)


@router.websocket("/ws/detection/live")
async def ws_live_detection(websocket: WebSocket):
    await stream_alerts(websocket, live_detections())
