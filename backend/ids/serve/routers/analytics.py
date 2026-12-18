from datetime import datetime, timedelta, timezone
from typing import Annotated, Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query

from backend import container
from backend.core.clock import utc_now
from backend.ids.analytics.history import AlertHistory, parse_utc
from backend.ids.analytics.report import AnalyticsReport

router = APIRouter(prefix="/api/analytics", tags=["analytics"])

MAX_WINDOW = timedelta(days=31)


def _report(
    history: Annotated[AlertHistory, Depends(container.alert_history)],
    from_time: Optional[str] = None,
    to_time: Optional[str] = None,
) -> AnalyticsReport:
    try:
        end = parse_utc(to_time) if to_time else datetime.now(timezone.utc)
        start = parse_utc(from_time) if from_time else end - timedelta(hours=1)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Times must be in ISO 8601 format") from exc
    if not timedelta(0) <= end - start <= MAX_WINDOW:
        raise HTTPException(status_code=400, detail="Time range must be between 0 and 31 days")
    return AnalyticsReport(history.between(start, end), start, end)


Report = Annotated[AnalyticsReport, Depends(_report)]


def _respond(data: Any) -> dict[str, Any]:
    return {"status": "success", "data": data, "timestamp": utc_now()}


@router.get("/summary")
def get_analytics_summary(report: Report):
    return _respond(report.full())


@router.get("/timeline")
def get_timeline(report: Report):
    return _respond(report.timeline())


@router.get("/attack-types")
def get_attack_types(report: Report):
    return _respond(report.attack_types())


@router.get("/severity")
def get_severity_breakdown(report: Report):
    return _respond(report.severity_breakdown())


@router.get("/top-talkers")
def get_top_talkers(report: Report, limit: int = Query(10, ge=1, le=100)):
    return _respond(report.top_talkers(limit))
