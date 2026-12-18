from collections import Counter
from typing import Annotated, Any

from fastapi import APIRouter, Depends, WebSocket

from backend import container
from backend.ids.alerts.mitigation import MitigationRepository
from backend.ids.alerts.sources import AlertSource, seed_alerts
from backend.ids.serve.streaming import stream_alerts

router = APIRouter(tags=["alerts"])

_RISK_WEIGHTS = {"critical": 40, "high": 20, "medium": 10, "low": 5}


def _visible_alerts(
    source: Annotated[AlertSource, Depends(container.alert_source)],
    mitigation: Annotated[MitigationRepository, Depends(container.mitigation_repository)],
) -> list[dict[str, Any]]:
    return mitigation.without_blocked(source.snapshot())


VisibleAlerts = Annotated[list[dict[str, Any]], Depends(_visible_alerts)]


@router.get("/api/alerts")
@router.get("/api/alerts/", include_in_schema=False)
def get_alerts(alerts: VisibleAlerts):
    return alerts


@router.get("/api/alerts/{alert_id}")
def get_alert(alert_id: str):
    matches = (alert for alert in seed_alerts() if alert["id"] == alert_id)
    return next(matches, {"error": f"Alert {alert_id} not found"})


@router.get("/api/stats")
@router.get("/api/stats/", include_in_schema=False)
def get_stats(alerts: VisibleAlerts):
    severities = Counter(alert.get("severity") for alert in alerts)
    risk = sum(weight * severities[name] for name, weight in _RISK_WEIGHTS.items())
    return {
        "total": len(alerts),
        "bySeverity": {name: severities[name] for name in _RISK_WEIGHTS},
        "byAttackType": Counter(alert.get("attack_type", "Unknown") for alert in alerts),
        "detectionRate": 95,
        "riskScore": min(100, risk / len(alerts)) if alerts else 0,
        "responseTime": 150,
    }


@router.websocket("/ws/alerts")
async def ws_alerts(websocket: WebSocket):
    await stream_alerts(websocket, container.alert_source().stream())
