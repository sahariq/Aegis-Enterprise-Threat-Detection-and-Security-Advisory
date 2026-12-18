from typing import Annotated, Any, Optional

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel

from backend.core.singleton import singleton
from backend.ids.mock_mode_controller import MockModeController

router = APIRouter(prefix="/api/mock", tags=["mock"])


@singleton
def mock_controller() -> MockModeController:
    return MockModeController()


Controller = Annotated[MockModeController, Depends(mock_controller)]


class MockModeRequest(BaseModel):
    enabled: bool


class MockStatusResponse(BaseModel):
    is_mock_mode: bool
    agent_metrics: Optional[dict[str, Any]] = None
    alert_stats: Optional[dict[str, Any]] = None


@router.post("/mode", response_model=MockStatusResponse)
def toggle_mock_mode(request: MockModeRequest, controller: Controller):
    if request.enabled:
        controller.enable_mock_mode()
    else:
        controller.disable_mock_mode()
    return controller.get_status()


@router.get("/status", response_model=MockStatusResponse)
def get_mock_status(controller: Controller):
    return controller.get_status()


@router.get("/alerts")
def get_mock_alerts(controller: Controller, limit: int = Query(50, ge=1, le=1000)) -> list[dict[str, Any]]:
    return controller.get_recent_alerts(limit)


@router.delete("/alerts")
def clear_mock_alerts(controller: Controller):
    controller.clear_alerts()
    return {"message": "Mock alerts cleared"}


@router.get("/stats")
def get_mock_stats(controller: Controller):
    return controller.get_status()


@router.get("/overview", deprecated=True)
def mock_overview():
    return {
        "deprecated": True,
        "message": "This endpoint is deprecated. Use /api/metrics/overview instead.",
        "redirect": "/api/metrics/overview",
    }
