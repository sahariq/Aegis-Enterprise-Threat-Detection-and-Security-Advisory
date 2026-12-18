import ipaddress
import logging
from typing import Annotated, Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel

from backend import container
from backend.core.firewall import block_source_commands, configured_firewall
from backend.core.logs import get_audit_logger, log_with_extra
from backend.ids.alerts.mitigation import MitigationRepository, new_record

router = APIRouter(prefix="/api/ids/actions", tags=["mitigation"])

Mitigation = Annotated[MitigationRepository, Depends(container.mitigation_repository)]
Limit = Annotated[int, Query(ge=1, le=1000)]

_ACTION_STATUS = {"applied": "success", "failed": "failed"}


class BlockIpRequest(BaseModel):
    alertId: Optional[str] = None
    ip: str
    attackType: Optional[str] = None


class FalsePositiveRequest(BaseModel):
    alertId: str
    label: Optional[str] = None
    confidence: Optional[float] = None
    severity: Optional[str] = None
    sourceIp: Optional[str] = None
    destinationIp: Optional[str] = None
    features: Optional[list[dict[str, Any]]] = None
    modelSignals: Optional[dict[str, float]] = None


class ActionResponse(BaseModel):
    success: bool
    message: str
    blocked_ips_count: Optional[int] = None
    feedback_count: Optional[int] = None
    firewall_applied: Optional[bool] = None


@router.post("/block-ip", response_model=ActionResponse)
def block_ip_action(request: BlockIpRequest, mitigation: Mitigation):
    try:
        ip = str(ipaddress.ip_address(request.ip.strip()))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="A valid IP address is required") from exc

    is_new = mitigation.block(ip)
    outcome = configured_firewall().apply(block_source_commands(ip))
    action = new_record(
        "act",
        type="block_ip",
        ip=ip,
        alert_id=request.alertId,
        attack_type=request.attackType,
        status=_ACTION_STATUS.get(outcome.state, "dry_run_ok"),
        already_blocked=not is_new,
        firewall_applied=outcome.applied,
        firewall_message=outcome.message,
    )
    mitigation.add_action(action)
    log_with_extra(get_audit_logger(), logging.INFO, "IDS mitigation action: block_ip", **action)

    result = "added to the block list" if is_new else "already blocked"
    return ActionResponse(
        success=True,
        message=f"IP {ip} {result} • {outcome.message}",
        blocked_ips_count=len(mitigation.blocked_ips()),
        firewall_applied=outcome.applied,
    )


@router.post("/false-positive", response_model=ActionResponse)
def false_positive_action(request: FalsePositiveRequest, mitigation: Mitigation):
    features = request.features or []
    feedback = new_record(
        "fb",
        alert_id=request.alertId,
        label=request.label,
        confidence=request.confidence,
        severity=request.severity,
        source_ip=request.sourceIp,
        destination_ip=request.destinationIp,
        features=features,
        model_signals=request.modelSignals or {},
        feature_count=len(features),
        status="queued",
    )
    action = new_record(
        "act",
        type="false_positive",
        ip=request.sourceIp,
        alert_id=request.alertId,
        attack_type=request.label,
        status="queued",
        feature_count=len(features),
    )
    mitigation.add_feedback(feedback, action)
    log_with_extra(get_audit_logger(), logging.INFO, "IDS feedback action: false_positive", **action)
    return ActionResponse(
        success=True,
        message=f"False positive feedback queued for {request.alertId} (features: {len(features)})",
        feedback_count=mitigation.feedback_count(),
    )


@router.get("/block-list")
def get_block_list(mitigation: Mitigation):
    ips = mitigation.blocked_ips()
    return {"count": len(ips), "ips": ips}


@router.get("/feedback")
def get_false_positive_feedback(mitigation: Mitigation, limit: Limit = 100):
    records = mitigation.recent_feedback(limit)
    return {"count": len(records), "records": records}


@router.get("/history")
def get_mitigation_history(mitigation: Mitigation, limit: Limit = 100):
    records = mitigation.recent_actions(limit)
    return {"count": len(records), "records": records}
