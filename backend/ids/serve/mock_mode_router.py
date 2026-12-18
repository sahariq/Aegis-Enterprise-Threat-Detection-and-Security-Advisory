"""
Mock Mode API Router for Aegis IDS
Provides endpoints to control mock mode and retrieve mock alerts.
"""

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel
from typing import Optional, List, Dict, Any
import logging

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/mock", tags=["mock"])


class MockModeRequest(BaseModel):
    """Request to enable/disable mock mode"""
    enabled: bool


class MockAlertResponse(BaseModel):
    """Mock alert response"""
    id: str
    timestamp: str
    src_ip: str
    dst_ip: str
    attack_type: str
    severity: str
    confidence: float
    model_used: str
    protocol: str
    is_mock: bool = True


class MockStatusResponse(BaseModel):
    """Mock mode status response"""
    is_mock_mode: bool
    agent_metrics: Optional[Dict[str, Any]] = None
    alert_stats: Optional[Dict[str, Any]] = None


# Global mock controller reference (will be set by app)
_mock_controller = None


def set_mock_controller(controller):
    """Set the mock controller instance"""
    global _mock_controller
    _mock_controller = controller


@router.post("/mode", response_model=MockStatusResponse)
async def toggle_mock_mode(request: MockModeRequest):
    """
    Enable or disable mock mode.
    When enabled, synthetic traffic flows through real ML models.
    """
    if _mock_controller is None:
        raise HTTPException(status_code=500, detail="Mock controller not initialized")
    
    try:
        if request.enabled:
            _mock_controller.enable_mock_mode()
        else:
            _mock_controller.disable_mock_mode()
        
        return _mock_controller.get_status()
    except Exception as e:
        logger.error(f"Error toggling mock mode: {e}")
        raise HTTPException(status_code=500, detail="Could not change mock mode")


@router.get("/status", response_model=MockStatusResponse)
async def get_mock_status():
    """Get current mock mode status"""
    if _mock_controller is None:
        raise HTTPException(status_code=500, detail="Mock controller not initialized")
    
    return _mock_controller.get_status()


@router.get("/alerts", response_model=List[Dict[str, Any]])
async def get_mock_alerts(limit: int = Query(50, ge=1, le=1000)):
    """Get recent mock alerts"""
    if _mock_controller is None:
        raise HTTPException(status_code=500, detail="Mock controller not initialized")
    
    return _mock_controller.get_recent_alerts(limit)


@router.delete("/alerts")
async def clear_mock_alerts():
    """Clear all mock alerts"""
    if _mock_controller is None:
        raise HTTPException(status_code=500, detail="Mock controller not initialized")
    
    _mock_controller.clear_alerts()
    return {"message": "Mock alerts cleared"}


@router.get("/stats", response_model=Dict[str, Any])
async def get_mock_stats():
    """Get mock mode statistics"""
    if _mock_controller is None:
        raise HTTPException(status_code=500, detail="Mock controller not initialized")
    
    status = _mock_controller.get_status()
    return {
        "is_mock_mode": status['is_mock_mode'],
        "alert_stats": status.get('alert_stats', {}),
        "agent_metrics": status.get('agent_metrics', {})
    }
