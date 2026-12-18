"""
Analytics API Endpoints
Summarises the alerts this server has sent to dashboards since it started.
"""

from collections import deque
from datetime import datetime, timedelta, timezone
from typing import Any, Deque, Dict, List, Optional, Tuple

from fastapi import APIRouter, HTTPException, Query

from .analytics_service import AnalyticsService

router = APIRouter(prefix="/api/analytics", tags=["analytics"])

_alerts: Deque[Dict[str, Any]] = deque(maxlen=20_000)


def _parse_time(value: str) -> datetime:
    """Parse an ISO timestamp as UTC. Detections carry local time with no offset."""
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)


def record_alert(alert: Dict[str, Any]) -> None:
    """Keep the fields analytics needs, under the names AnalyticsService expects."""
    if str(alert.get("label", "")).upper() == "BENIGN":
        return
    try:
        timestamp = _parse_time(alert["timestamp"])
    except (KeyError, ValueError, TypeError, AttributeError):
        return
    _alerts.append(
        {
            "timestamp": timestamp.isoformat(),
            "severity": str(alert.get("severity", "info")).lower(),
            "attack_type": alert.get("attack_type") or alert.get("type") or alert.get("label") or "Unknown",
            "source_ip": alert.get("src_ip") or alert.get("source_ip") or alert.get("sourceIp") or "Unknown",
            "confidence": alert.get("confidence", alert.get("score", 0)),
        }
    )


def _window(from_time: Optional[str], to_time: Optional[str]) -> Tuple[datetime, datetime]:
    try:
        end = _parse_time(to_time) if to_time else datetime.now(timezone.utc)
        start = _parse_time(from_time) if from_time else end - timedelta(hours=1)
    except ValueError:
        raise HTTPException(status_code=400, detail="Times must be in ISO 8601 format")
    if not timedelta(0) <= end - start <= timedelta(days=31):
        raise HTTPException(status_code=400, detail="Time range must be between 0 and 31 days")
    return start, end


def _respond(data: Any) -> Dict[str, Any]:
    return {"status": "success", "data": data, "timestamp": datetime.now(timezone.utc).isoformat()}


def _select(start: datetime, end: datetime) -> Tuple[AnalyticsService, List[Dict[str, Any]]]:
    service = AnalyticsService(list(_alerts))
    return service, service._filter_by_time(start, end)


@router.get("/summary")
def get_analytics_summary(from_time: Optional[str] = Query(None), to_time: Optional[str] = Query(None)):
    """Everything the analytics dashboard shows for a time range."""
    start, end = _window(from_time, to_time)
    return _respond(AnalyticsService(list(_alerts)).get_time_range_data(start, end))


@router.get("/timeline")
def get_timeline(from_time: Optional[str] = Query(None), to_time: Optional[str] = Query(None)):
    """Alert counts over time, by severity."""
    start, end = _window(from_time, to_time)
    service, alerts = _select(start, end)
    return _respond(service._compute_timeline(alerts, start, end))


@router.get("/attack-types")
def get_attack_types(from_time: Optional[str] = Query(None), to_time: Optional[str] = Query(None)):
    """Attack type distribution."""
    service, alerts = _select(*_window(from_time, to_time))
    return _respond(service._compute_attack_distribution(alerts))


@router.get("/severity")
def get_severity_breakdown(from_time: Optional[str] = Query(None), to_time: Optional[str] = Query(None)):
    """Severity breakdown."""
    service, alerts = _select(*_window(from_time, to_time))
    return _respond(service._compute_severity_breakdown(alerts))


@router.get("/top-talkers")
def get_top_talkers(
    limit: int = Query(10, ge=1, le=100),
    from_time: Optional[str] = Query(None),
    to_time: Optional[str] = Query(None),
):
    """Source IPs with the most alerts."""
    service, alerts = _select(*_window(from_time, to_time))
    return _respond(service._compute_top_talkers(alerts, limit))
