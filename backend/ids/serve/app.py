import asyncio
import ipaddress
import json
import os
import logging
import subprocess
from secrets import SystemRandom
from threading import Lock
import time
from datetime import datetime
from pathlib import Path
from dataclasses import asdict
from typing import Any, Dict, List, Optional
from uuid import uuid4

from fastapi import FastAPI, WebSocket, HTTPException, Query, Path as PathParam, Request
from fastapi.middleware.cors import CORSMiddleware
from starlette.websockets import WebSocketDisconnect, WebSocketState
from pydantic import BaseModel

from backend import auth
from backend.chatbot.api import router as chatbot_router
from backend.ids.loaders import load_alert_seed
from backend.ids.mock_mode_controller import MockModeController
from backend.ids.models import models  # ModelRegistry instance
from backend.ids.serve import analytics_api
from backend.ids.serve.detection_service import detection_service
from backend.ids.serve.logger_config import get_audit_logger, get_error_logger, get_system_logger, log_with_extra
from backend.ids.serve.mock_mode_router import router as mock_mode_router, set_mock_controller
from backend.ids.simulate_flows import random_flow  # for demo mode
from backend.pentest.api import router as pentest_router

# Initialize loggers
audit_logger = get_audit_logger()
error_logger = get_error_logger()
system_logger = get_system_logger()
secure_random = SystemRandom()

# ---------------------------------------------------------------------
# App setup
# ---------------------------------------------------------------------
app = FastAPI(title="Aegis IDS Mock Service", version="0.2.0")

app.include_router(auth.router)
app.include_router(pentest_router)
app.include_router(mock_mode_router)
app.include_router(analytics_api.router)
app.include_router(chatbot_router)

# Vite dev server (5173, 5174) and nginx (80)
default_origins = [
    "http://localhost",
    "http://localhost:80",
    "http://localhost:5173",
    "http://localhost:5174",
]
env_origins = os.getenv("CORS_ALLOWED_ORIGINS", "").split(",")
origins = list(set(default_origins + [o.strip() for o in env_origins if o.strip()]))

# Added before CORS so that CORS wraps it and 401 responses stay readable.
app.add_middleware(auth.AuthMiddleware, allowed_origins=origins)

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Add audit logging middleware
@app.middleware("http")
async def log_requests(request: Request, call_next):
    start_time = time.time()
    
    try:
        response = await call_next(request)
        duration = time.time() - start_time
        
        # Log successful request
        log_with_extra(
            audit_logger,
            20,  # INFO
            f"{request.method} {request.url.path} {response.status_code}",
            method=request.method,
            path=str(request.url.path),
            query_params=dict(request.query_params),
            status_code=response.status_code,
            duration_ms=duration * 1000,
            client_ip=request.client.host if request.client else "unknown"
        )
        
        return response
        
    except Exception as e:
        duration = time.time() - start_time
        error_logger.error(
            f"Request failed: {request.method} {request.url.path} - {str(e)}",
            exc_info=True
        )
        log_with_extra(
            audit_logger,
            40,  # ERROR
            f"{request.method} {request.url.path} 500",
            method=request.method,
            path=str(request.url.path),
            query_params=dict(request.query_params),
            status_code=500,
            duration_ms=duration * 1000,
            client_ip=request.client.host if request.client else "unknown",
            error=str(e)
        )
        raise

@app.on_event("startup")
async def load_mock_and_models():
    auth.check_configuration()

    system_logger.info("[Startup] Loading detection models...")
    try:
        models.load_models()
    except Exception as e:
        system_logger.error(f"[Startup] FAILED to load detection models: {e}")
        system_logger.warning("[Startup] Continuing in MOCK MODE for detection services.")
    
    # Load detection service models
    system_logger.info("[Startup] Loading detection service...")
    try:
        detection_service.load_models()
        detection_service.load_datasets()
        
        # Pre-fill prediction cache for instant responses
        system_logger.info("[Startup] Pre-filling prediction cache for fast responses...")
        detection_service._ensure_cache_filled()
    except Exception as e:
        system_logger.error(f"[Startup] FAILED to initialize detection service: {e}")
    
    # Initialize mock mode controller
    mock_controller = MockModeController(model_registry=models)
    set_mock_controller(mock_controller)
    app.state.mock_controller = mock_controller
    
    # Initialize runtime mode state (mutable)
    app.state.current_mode = os.getenv("MODE", "static").lower()

    # Restore IDS mitigation runtime state from disk
    _load_runtime_state()
    
    system_logger.info(f"[Startup] System ready! Mode: {app.state.current_mode}")

# ---------------------------------------------------------------------
# Environment mode
# ---------------------------------------------------------------------
# MODE=demo -> random simulated alerts
# MODE=static -> fixed seed list
# MODE=live -> read from live_alerts.json (real packet capture)

# Functions to get current mode (mutable at runtime)
def get_current_mode():
    if not hasattr(app.state, 'current_mode'):
        app.state.current_mode = os.getenv("MODE", "static").lower()
    return app.state.current_mode

def is_demo_mode():
    return get_current_mode() == "demo"

def is_live_mode():
    return get_current_mode() == "live"

# Load static alerts (used in static mode)
ALERTS: List[dict] = load_alert_seed() or []

# Live alerts file
def _resolve_live_alerts_path() -> Path:
    configured = os.getenv("LIVE_ALERTS_FILE")
    if configured:
        return Path(configured).expanduser().resolve()

    candidates = [
        Path.cwd() / "live_alerts.json",
        Path(__file__).resolve().parents[3] / "live_alerts.json",
        Path(__file__).resolve().parents[2] / "live_alerts.json",
    ]

    for candidate in candidates:
        if candidate.exists():
            return candidate

    return candidates[0]


LIVE_ALERTS_PATH = _resolve_live_alerts_path()

# IDS mitigation runtime state
BLOCKED_IPS: set[str] = set()
FALSE_POSITIVE_FEEDBACK: List[Dict[str, Any]] = []
MITIGATION_ACTIONS: List[Dict[str, Any]] = []
STATE_LOCK = Lock()


def _get_actions_state_file() -> Path:
    configured_path = os.getenv("IDS_ACTIONS_STATE_FILE")
    if configured_path:
        return Path(configured_path)
    return auth.data_dir() / "ids_runtime_actions.json"


ACTIONS_STATE_FILE = _get_actions_state_file()


def _trim_runtime_state() -> None:
    if len(FALSE_POSITIVE_FEEDBACK) > 5000:
        del FALSE_POSITIVE_FEEDBACK[: len(FALSE_POSITIVE_FEEDBACK) - 5000]
    if len(MITIGATION_ACTIONS) > 2000:
        del MITIGATION_ACTIONS[: len(MITIGATION_ACTIONS) - 2000]


def _save_runtime_state() -> None:
    with STATE_LOCK:
        payload = {
            "version": 1,
            "saved_at": datetime.utcnow().isoformat() + "Z",
            "blocked_ips": sorted(BLOCKED_IPS),
            "false_positive_feedback": list(FALSE_POSITIVE_FEEDBACK),
            "mitigation_actions": list(MITIGATION_ACTIONS),
        }

    try:
        ACTIONS_STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
        temp_file = ACTIONS_STATE_FILE.with_suffix(ACTIONS_STATE_FILE.suffix + ".tmp")
        temp_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        temp_file.replace(ACTIONS_STATE_FILE)
    except Exception as exc:
        error_logger.error(f"Failed to persist IDS runtime state: {exc}")


def _load_runtime_state() -> None:
    if not ACTIONS_STATE_FILE.exists():
        system_logger.info(f"[Startup] No IDS runtime state file found at {ACTIONS_STATE_FILE}")
        return

    try:
        data = json.loads(ACTIONS_STATE_FILE.read_text(encoding="utf-8"))

        blocked_ips = data.get("blocked_ips", [])
        feedback_records = data.get("false_positive_feedback", [])
        mitigation_actions = data.get("mitigation_actions", [])

        with STATE_LOCK:
            BLOCKED_IPS.clear()
            BLOCKED_IPS.update(str(ip).strip() for ip in blocked_ips if str(ip).strip())

            FALSE_POSITIVE_FEEDBACK.clear()
            FALSE_POSITIVE_FEEDBACK.extend(feedback_records if isinstance(feedback_records, list) else [])

            MITIGATION_ACTIONS.clear()
            MITIGATION_ACTIONS.extend(mitigation_actions if isinstance(mitigation_actions, list) else [])

            _trim_runtime_state()

        system_logger.info(
            "[Startup] Restored IDS runtime state: "
            f"blocked_ips={len(BLOCKED_IPS)}, "
            f"feedback={len(FALSE_POSITIVE_FEEDBACK)}, "
            f"actions={len(MITIGATION_ACTIONS)}"
        )
    except Exception as exc:
        error_logger.error(f"Failed to load IDS runtime state from {ACTIONS_STATE_FILE}: {exc}")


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
    features: Optional[List[Dict[str, Any]]] = None
    modelSignals: Optional[Dict[str, float]] = None


class ActionResponse(BaseModel):
    success: bool
    message: str
    blocked_ips_count: Optional[int] = None
    feedback_count: Optional[int] = None
    firewall_applied: Optional[bool] = None


def _apply_firewall_block(ip: str) -> tuple[bool, str]:
    firewall_mode = os.getenv("IDS_FIREWALL_MODE", "dry-run").strip().lower()
    if firewall_mode not in {"disabled", "dry-run", "enforce"}:
        firewall_mode = "dry-run"

    if firewall_mode == "disabled":
        return False, "Firewall integration disabled (IDS_FIREWALL_MODE=disabled)"

    if firewall_mode == "dry-run":
        return False, "Firewall dry-run mode active (IDS_FIREWALL_MODE=dry-run)"

    attempts: List[str] = []
    command_candidates: List[List[str]] = [
        ["nft", "add", "rule", "inet", "filter", "input", "ip", "saddr", ip, "drop"],
        ["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"],
    ]

    for command in command_candidates:
        try:
            subprocess.run(command, check=True, capture_output=True, text=True)
            return True, f"Firewall rule applied via {command[0]}"
        except FileNotFoundError:
            attempts.append(f"{command[0]} not found")
        except subprocess.CalledProcessError as exc:
            stderr = (exc.stderr or "").strip()
            attempts.append(f"{command[0]} failed: {stderr or exc.returncode}")

    details = "; ".join(attempts) if attempts else "unknown firewall error"
    return False, f"Firewall command failed ({details})"


def _extract_source_ip(alert: Dict[str, Any]) -> Optional[str]:
    return alert.get("src_ip") or alert.get("source_ip") or alert.get("sourceIp")


def _is_ip_blocked(ip: Optional[str]) -> bool:
    if not ip:
        return False
    with STATE_LOCK:
        return ip in BLOCKED_IPS


def _filter_blocked_alerts(alerts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    with STATE_LOCK:
        if not BLOCKED_IPS:
            return alerts
        blocked_snapshot = set(BLOCKED_IPS)

    if not blocked_snapshot:
        return alerts
    return [alert for alert in alerts if _extract_source_ip(alert) not in blocked_snapshot]


async def _safe_websocket_close(websocket: WebSocket) -> None:
    if websocket.application_state == WebSocketState.DISCONNECTED:
        return
    try:
        await websocket.close()
    except RuntimeError:
        return


# ---------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------
@app.get("/")
def root():
    """Simple root route."""
    return {
        "message": "Aegis IDS mock service running.",
        "endpoints": [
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
            "/ws/detection/live"
        ],
    }


@app.get("/api/health")
def health():
    """Health check route."""
    return {
        "status": "ok",
        "service": "ids-mock",
        "mode": get_current_mode(),
        "alerts_loaded": len(ALERTS),
    }


@app.get("/api/alerts")
@app.get("/api/alerts/")
def get_alerts():
    """
    Return alerts depending on mode.
    - demo mode: return random simulated alert
    - live mode: return alerts from live capture
    - static mode: return preloaded seed alerts
    """
    mode = get_current_mode()
    system_logger.debug(f"/api/alerts requested in mode={mode}, alerts_loaded={len(ALERTS)}")
    
    if is_demo_mode():
        result = [random_flow()]
        result = _filter_blocked_alerts(result)
        return result
    elif is_live_mode():
        # Read from live capture file
        if LIVE_ALERTS_PATH.exists():
            try:
                with LIVE_ALERTS_PATH.open('r', encoding='utf-8') as f:
                    lines = f.readlines()
                    # Get last 50 alerts
                    recent_lines = lines[-50:] if len(lines) > 50 else lines
                    alerts = [json.loads(line.strip()) for line in recent_lines if line.strip()]
                    alerts = _filter_blocked_alerts(alerts)
                    return alerts
            except Exception as e:
                error_logger.warning(f"Failed reading live alerts file: {e}")
                return []
            system_logger.debug(f"Live alerts file not found at {LIVE_ALERTS_PATH}")
        return []
    
    return _filter_blocked_alerts(ALERTS)


@app.get("/api/alerts/{alert_id}")
def get_alert(alert_id: str):
    """Return single alert by ID."""
    for alert in ALERTS:
        if alert["id"] == alert_id:
            return alert
    return {"error": f"Alert {alert_id} not found"}


@app.get("/api/stats")
@app.get("/api/stats/")
def get_stats():
    """
    Return alert statistics.
    Calculates stats from current alerts.
    """
    alerts = get_alerts()
    
    # Calculate statistics
    stats = {
        "total": len(alerts),
        "bySeverity": {
            "critical": sum(1 for a in alerts if a.get("severity") == "critical"),
            "high": sum(1 for a in alerts if a.get("severity") == "high"),
            "medium": sum(1 for a in alerts if a.get("severity") == "medium"),
            "low": sum(1 for a in alerts if a.get("severity") == "low"),
        },
        "byAttackType": {},
        "detectionRate": 95,
        "riskScore": 0,
        "responseTime": 150,
    }
    
    # Count by attack type
    for alert in alerts:
        attack_type = alert.get("attack_type", "Unknown")
        stats["byAttackType"][attack_type] = stats["byAttackType"].get(attack_type, 0) + 1
    
    # Calculate risk score (0-100)
    if stats["total"] > 0:
        stats["riskScore"] = min(
            100,
            (stats["bySeverity"]["critical"] * 40 +
             stats["bySeverity"]["high"] * 20 +
             stats["bySeverity"]["medium"] * 10 +
             stats["bySeverity"]["low"] * 5) / stats["total"]
        )
    
    return stats


@app.post("/api/ids/actions/block-ip", response_model=ActionResponse)
def block_ip_action(request: BlockIpRequest):
    """Register a source IP as blocked for IDS alert suppression and mitigation tracking."""
    try:
        ip = str(ipaddress.ip_address(request.ip.strip()))
    except ValueError:
        raise HTTPException(status_code=400, detail="A valid IP address is required")

    action = {
        "id": f"act-{uuid4()}",
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "type": "block_ip",
        "ip": ip,
        "alert_id": request.alertId,
        "attack_type": request.attackType,
        "status": "pending",
    }

    with STATE_LOCK:
        already_blocked = ip in BLOCKED_IPS
        BLOCKED_IPS.add(ip)
        action["already_blocked"] = already_blocked
        MITIGATION_ACTIONS.append(action)
        _trim_runtime_state()

    firewall_applied, firewall_message = _apply_firewall_block(ip)
    action["firewall_applied"] = firewall_applied
    action["firewall_message"] = firewall_message
    enforcing = os.getenv("IDS_FIREWALL_MODE", "").strip().lower() == "enforce"
    action["status"] = "success" if firewall_applied else "failed" if enforcing else "dry_run_ok"

    _save_runtime_state()

    log_with_extra(
        audit_logger,
        20,
        "IDS mitigation action: block_ip",
        action_type="block_ip",
        ip=ip,
        alert_id=request.alertId,
        attack_type=request.attackType,
        already_blocked=already_blocked,
        firewall_applied=firewall_applied,
        firewall_message=firewall_message,
    )

    message = f"IP {ip} already blocked" if already_blocked else f"IP {ip} added to the block list"
    message = f"{message} • {firewall_message}"
    with STATE_LOCK:
        blocked_count = len(BLOCKED_IPS)

    return ActionResponse(
        success=True,
        message=message,
        blocked_ips_count=blocked_count,
        firewall_applied=firewall_applied,
    )


@app.post("/api/ids/actions/false-positive", response_model=ActionResponse)
def false_positive_action(request: FalsePositiveRequest):
    """Record analyst false-positive feedback for retraining pipelines."""
    feature_count = len(request.features or [])
    record = {
        "id": f"fb-{uuid4()}",
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "alert_id": request.alertId,
        "label": request.label,
        "confidence": request.confidence,
        "severity": request.severity,
        "source_ip": request.sourceIp,
        "destination_ip": request.destinationIp,
        "features": request.features or [],
        "model_signals": request.modelSignals or {},
        "feature_count": feature_count,
        "status": "queued",
    }

    action = {
        "id": f"act-{uuid4()}",
        "timestamp": record["timestamp"],
        "type": "false_positive",
        "ip": request.sourceIp,
        "alert_id": request.alertId,
        "attack_type": request.label,
        "status": "queued",
        "feature_count": feature_count,
    }

    with STATE_LOCK:
        FALSE_POSITIVE_FEEDBACK.append(record)
        MITIGATION_ACTIONS.append(action)
        _trim_runtime_state()

    _save_runtime_state()

    log_with_extra(
        audit_logger,
        20,
        "IDS feedback action: false_positive",
        action_type="false_positive",
        alert_id=request.alertId,
        label=request.label,
        confidence=request.confidence,
        severity=request.severity,
        feature_count=feature_count,
    )

    with STATE_LOCK:
        feedback_count = len(FALSE_POSITIVE_FEEDBACK)

    return ActionResponse(
        success=True,
        message=f"False positive feedback queued for {request.alertId} (features: {feature_count})",
        feedback_count=feedback_count,
    )


@app.get("/api/ids/actions/block-list")
def get_block_list():
    """Return currently blocked source IP addresses."""
    with STATE_LOCK:
        blocked_ips = sorted(BLOCKED_IPS)

    return {
        "count": len(blocked_ips),
        "ips": blocked_ips,
    }


@app.get("/api/ids/actions/feedback")
def get_false_positive_feedback(limit: int = Query(100, ge=1, le=1000)):
    """Return recent false-positive feedback records."""
    with STATE_LOCK:
        records = list(FALSE_POSITIVE_FEEDBACK[-limit:])

    return {
        "count": len(records),
        "records": records,
    }


@app.get("/api/ids/actions/history")
def get_mitigation_history(limit: int = Query(100, ge=1, le=1000)):
    """Return recent mitigation actions for analyst audit timelines."""
    with STATE_LOCK:
        records = list(MITIGATION_ACTIONS[-limit:])

    records.reverse()
    return {
        "count": len(records),
        "records": records,
    }


@app.get("/api/models/status")
def get_model_status():
    """Return the loading status of ML models."""
    return {
        "syn_loaded": models.syn_xgb is not None,
        "mitm_loaded": models.mitm_xgb is not None,
        "doh_loaded": models.doh_stacked_rf is not None
    }


@app.get("/api/mock/alerts")
def mock_alerts(n: int = 50, phase: str = "dataset", benign_ratio: float | None = None):
    """Generate mock alerts - deprecated, use /api/detection/live instead."""
    return {
        "deprecated": True,
        "message": "This endpoint is deprecated. Use /api/detection/live instead.",
        "redirect": "/api/detection/live"
    }


@app.get("/api/mock/overview")
def mock_overview():
    """Get overview metrics - deprecated, use /api/metrics/overview instead."""
    return {
        "deprecated": True,
        "message": "This endpoint is deprecated. Use /api/metrics/overview instead.",
        "redirect": "/api/metrics/overview"
    }


# ---------------------------------------------------------------------
# Live Detection Endpoints (using real ML models)
# ---------------------------------------------------------------------
@app.get("/api/detection/live")
def get_live_detections(
    n: int = Query(10, ge=1, le=1000, description="Number of detections to generate"),
    attack_type: Optional[str] = Query(None, description="Specific attack type: Syn, mitm_arp, doh, or all")
):
    """Generate live detections using real ML models on test datasets."""
    attack_types = None
    if attack_type and attack_type.lower() != "all":
        attack_types = [attack_type]
    
    detections = detection_service.generate_detections(num_flows=n, attack_types=attack_types)
    for detection in detections:
        analytics_api.record_alert(detection)
    metrics = detection_service.get_metrics()
    
    return {
        "detections": detections,
        "count": len(detections),
        "metrics": metrics,
        "timestamp": datetime.now().isoformat()
    }


@app.get("/api/detection/metrics")
def get_detection_metrics():
    """Get current detection performance metrics."""
    return detection_service.get_metrics()


@app.get("/api/detection/info")
def get_detection_info():
    """Get information about loaded models and datasets."""
    return detection_service.get_model_info()


# Cache for metrics overview (60 second TTL)
_metrics_cache = {"data": None, "timestamp": 0}
METRICS_CACHE_TTL = 60  # seconds

@app.get("/api/metrics/overview")
async def get_metrics_overview():
    """Get comprehensive metrics overview from detection service - FAST with caching."""
    import time
    
    # Check cache first
    current_time = time.time()
    if _metrics_cache["data"] and (current_time - _metrics_cache["timestamp"]) < METRICS_CACHE_TTL:
        return _metrics_cache["data"]
    
    metrics = detection_service.get_metrics()
    model_info = detection_service.get_model_info()
    
    # Use smaller sample size for speed (cache makes this instant)
    sample_size = 30
    detections = detection_service.generate_detections(sample_size)
    
    # Calculate attack counts
    attack_counts = {}
    for det in detections:
        attack_type = det.get('attack_type', 'Unknown')
        attack_counts[attack_type] = attack_counts.get(attack_type, 0) + 1
    
    # Calculate severity counts
    severity_counts = {"low": 0, "medium": 0, "high": 0, "critical": 0}
    for det in detections:
        sev = det.get('severity', 'medium').lower()
        if sev in severity_counts:
            severity_counts[sev] += 1
    
    total_attacks = sum(1 for d in detections if d.get('label') == 'ATTACK')
    
    from datetime import datetime, timedelta
    now = datetime.now()
    time_ago = now - timedelta(minutes=5)
    
    response = {
        "time_range": {
            "from": time_ago.isoformat(),
            "to": now.isoformat()
        },
        "total_detections": metrics["total_predictions"],
        "total_alerts": total_attacks,
        "detection_rate": metrics.get("accuracy", 0),
        "total_flows": metrics["total_predictions"],
        "attack_counts": attack_counts,
        "severity_counts": severity_counts,
        "last_updated": now.isoformat(),
        "models_active": model_info["models_loaded"],
        "performance": {
            "accuracy": metrics["accuracy"],
            "precision": metrics["precision"],
            "recall": metrics["recall"],
            "f1_score": metrics["f1_score"]
        },
        "cached": False
    }
    
    # Update cache
    _metrics_cache["data"] = response
    _metrics_cache["timestamp"] = current_time
    
    return response


@app.get("/api/system/status")
async def get_system_status():
    """Get system status including loaded models."""
    model_info = detection_service.get_model_info()
    
    return {
        "models": [
            {
                "name": name,
                "type": info["type"],
                "attacks": info["classes"],
                "status": "active"
            }
            for name, info in model_info["models"].items()
        ],
        "supported_attack_types": list(model_info["models"].keys()),
        "environment": {
            "gpu_available": False,
            "device": "cpu",
            "python_version": "3.10"
        },
        "status": "healthy"
    }


@app.get("/api/explainability/{detection_id}")
async def get_explainability(detection_id: str):
    """Get SHAP explainability for a detection."""
    try:
        import json
        from pathlib import Path
        
        # Determine attack type from detection ID
        detection_id_lower = detection_id.lower()
        attack_type = None
        shap_file_name = None
        model_name = None
        
        if detection_id_lower.startswith("syn_"):
            attack_type = "syn"
            shap_file_name = "shap_syn_example.json"
            model_name = "SYN Flood Detection (XGBoost + Ensemble)"
        elif detection_id_lower.startswith("mitm_arp_") or detection_id_lower.startswith("mitm_"):
            attack_type = "mitm_arp"
            shap_file_name = "shap_mitm_arp_example.json"
            model_name = "MITM ARP Spoofing Detection (XGBoost + CNN-LSTM)"
        elif detection_id_lower.startswith("doh_") or detection_id_lower.startswith("dns_"):
            attack_type = "doh"
            shap_file_name = "shap_doh_example.json"
            model_name = "DoH Detection — Balanced Stacked RF (3-class)"
        else:
            # Fallback to DoH example for unknown types
            attack_type = "doh"
            shap_file_name = "shap_doh_example.json"
            model_name = "DoH Detection — Balanced Stacked RF (3-class)"
        
        # Load appropriate SHAP file
        # Try multiple possible paths (relative to current file location)
        base_paths = [
            Path(__file__).parent.parent.parent.parent / "seed",  # From serve/ -> ids/ -> backend/ -> root/seed
            Path("../seed"),  # Relative to current working directory
            Path("seed"),  # If running from root
        ]
        
        shap_file = None
        for base_path in base_paths:
            candidate = base_path / shap_file_name
            if candidate.exists():
                shap_file = candidate
                break
        
        # If specific file doesn't exist, try the default
        if not shap_file:
            for base_path in base_paths:
                candidate = base_path / "shap_example.json"
                if candidate.exists():
                    shap_file = candidate
                    break
        
        base_value = 0.5
        feature_importance = {}
        explanation_text = ""
        
        if not shap_file or not shap_file.exists():
            # Return a mock explanation instead of failing
            feature_importance = {
                "packet_rate": 0.15,
                "flow_duration": 0.12,
                "byte_count": 0.10,
                "packet_count": 0.08,
                "inter_arrival_time": 0.06
            }
            explanation_text = f"This detection was classified based on network flow characteristics. The model '{model_name}' identified suspicious patterns in packet behavior."
        else:
            with open(shap_file, 'r') as f:
                shap_data = json.load(f)
            
            # Create feature importance dict
            for i, feature in enumerate(shap_data["features"]):
                feature_importance[feature] = shap_data["shap_values"][i]
            
            # Create explanation narrative
            top_features = sorted(
                feature_importance.items(),
                key=lambda x: abs(x[1]),
                reverse=True
            )[:5]
            
            explanation_text = f"This detection was classified based on {len(top_features)} key features. "
            explanation_text += f"The most influential feature was '{top_features[0][0]}' with a SHAP value of {top_features[0][1]:.4f}, "
            if len(top_features) > 1:
                explanation_text += f"followed by '{top_features[1][0]}' ({top_features[1][1]:.4f}). "
            explanation_text += "Positive SHAP values push the prediction towards 'ATTACK', while negative values indicate 'BENIGN' characteristics."
            
            base_value = shap_data.get("base_value", 0.5)
        
        return {
            "detection_id": detection_id,
            "method": "shap_tree",
            "feature_importance": feature_importance,
            "explanation": explanation_text,
            "model_used": model_name,
            "base_value": base_value
        }
    except Exception as e:
        # Log error but return a basic explanation instead of failing completely
        import logging
        logging.error(f"Explainability error for {detection_id}: {str(e)}")
        
        # Return a fallback explanation
        return {
            "detection_id": detection_id,
            "method": "shap_tree",
            "feature_importance": {
                "packet_rate": 0.15,
                "flow_duration": 0.12,
                "byte_count": 0.10
            },
            "explanation": "This detection was classified based on network flow characteristics. Detailed feature importance is being computed.",
            "model_used": "Aegis IDS Ensemble",
            "base_value": 0.5
        }


@app.websocket("/ws/detection/live")
async def ws_live_detection(websocket: WebSocket):
    """
    WebSocket endpoint for streaming live ML predictions.
    Continuously generates detections from test datasets using loaded models.
    """
    await websocket.accept()

    try:
        while True:
            # Generate a single detection (randomly choose attack type)
            detections = detection_service.generate_detections(num_flows=1)
            
            if detections:
                detection = detections[0]
                if not _is_ip_blocked(_extract_source_ip(detection)):
                    analytics_api.record_alert(detection)
                    await websocket.send_text(json.dumps(detection))
            
            # Wait before next detection (adjustable rate)
            await asyncio.sleep(secure_random.uniform(0.5, 2.0))
    except WebSocketDisconnect:
        system_logger.debug("WebSocket /ws/detection/live disconnected")
    except Exception as e:
        error_logger.error(f"WebSocket /ws/detection/live error: {e}")
    finally:
        await _safe_websocket_close(websocket)


@app.websocket("/ws/alerts")
async def ws_alerts(websocket: WebSocket):
    """
    WebSocket live alerts stream.
    - demo mode: sends random alerts continuously
    - live mode: tails live_alerts.json file
    - static mode: replays seed alerts once
    """
    await websocket.accept()

    try:
        # --- LIVE MODE ---
        if is_live_mode():
            last_position = 0
            while True:
                if LIVE_ALERTS_PATH.exists():
                    try:
                        with LIVE_ALERTS_PATH.open('r', encoding='utf-8') as f:
                            f.seek(last_position)
                            lines = f.readlines()
                            last_position = f.tell()

                            for line in lines:
                                if line.strip():
                                    alert = json.loads(line.strip())
                                    if not _is_ip_blocked(_extract_source_ip(alert)):
                                        analytics_api.record_alert(alert)
                                        await websocket.send_text(json.dumps(alert))
                    except Exception:
                        error_logger.warning("Failed to read/parse live alerts stream chunk")
                await asyncio.sleep(0.5)

        # --- DEMO MODE ---
        elif is_demo_mode():
            while True:
                alert = random_flow()
                if not _is_ip_blocked(_extract_source_ip(alert)):
                    analytics_api.record_alert(alert)
                    await websocket.send_text(json.dumps(alert))
                await asyncio.sleep(secure_random.uniform(1.0, 2.5))

        # --- STATIC MODE ---
        else:
            if not ALERTS:
                await websocket.send_text(json.dumps({"info": "no alerts found"}))
            else:
                for alert in ALERTS:
                    alert["timestamp"] = datetime.utcnow().isoformat() + "Z"
                    if not _is_ip_blocked(_extract_source_ip(alert)):
                        analytics_api.record_alert(alert)
                        await websocket.send_text(json.dumps(alert))
                    await asyncio.sleep(1.5)
    except WebSocketDisconnect:
        system_logger.debug("WebSocket /ws/alerts disconnected")
    finally:
        await _safe_websocket_close(websocket)


# ---------------------------------------------------------------------
# 3-Phase Evaluation Endpoints
# ---------------------------------------------------------------------
@app.get("/api/evaluation/phase1/{attack_type}")
async def run_phase1_evaluation(
    attack_type: str = PathParam(..., description="Attack type: Syn, mitm_arp, or doh")
):
    """
    Phase 1: Dataset-Level Evaluation
    Returns classic ML metrics (accuracy, precision, recall, F1, confusion matrix, ROC-AUC)
    """
    try:
        from evaluation.phase1_dataset_evaluation import Phase1DatasetEvaluator
        
        # Map attack type to paths
        model_paths = {
            "Syn": ("artifacts/Syn/xgb_baseline.joblib", "datasets/processed/Syn/test.parquet"),
            "mitm_arp": ("artifacts/mitm_arp/xgb_baseline.joblib", "datasets/processed/mitm_arp/test.parquet"),
            "doh": ("artifacts/DoH/stacked_rf_model.joblib", "datasets/processed/DoH/test.parquet")
        }
        
        if attack_type not in model_paths:
            raise HTTPException(status_code=400, detail=f"Invalid attack type. Must be one of: {list(model_paths.keys())}")
        
        model_path, test_data_path = model_paths[attack_type]
        
        # Run evaluation
        evaluator = Phase1DatasetEvaluator(
            model_path=model_path,
            test_data_path=test_data_path,
            output_dir=f"evaluation/results/phase1_{attack_type}"
        )
        
        results = evaluator.evaluate_full_dataset()
        
        return {
            "phase": 1,
            "attack_type": attack_type,
            "results": results,
            "timestamp": datetime.now().isoformat()
        }
    except HTTPException:
        raise
    except Exception as e:
        logging.exception("Evaluation failed")
        raise HTTPException(status_code=500, detail="Evaluation failed") from e


@app.get("/api/evaluation/phase2/{attack_type}")
async def run_phase2_evaluation(
    attack_type: str = PathParam(..., description="Attack type: Syn, mitm_arp, or doh"),
    scenario: Optional[str] = Query(None, description="Scenario: all_benign, pure_attack, mixed_timeline, stealth_slow")
):
    """
    Phase 2: Scenario-Based Evaluation
    Tests model behavior with realistic traffic sequences over time
    """
    try:
        from evaluation.phase2_scenario_evaluation import Phase2ScenarioEvaluator
        
        model_paths = {
            "Syn": ("artifacts/Syn/xgb_baseline.joblib", "datasets/processed/Syn/test.parquet"),
            "mitm_arp": ("artifacts/mitm_arp/xgb_baseline.joblib", "datasets/processed/mitm_arp/test.parquet"),
            "doh": ("artifacts/DoH/stacked_rf_model.joblib", "datasets/processed/DoH/test.parquet")
        }
        
        if attack_type not in model_paths:
            raise HTTPException(status_code=400, detail=f"Invalid attack type. Must be one of: {list(model_paths.keys())}")
        
        model_path, test_data_path = model_paths[attack_type]
        
        evaluator = Phase2ScenarioEvaluator(
            model_path=model_path,
            test_data_path=test_data_path,
            output_dir=f"evaluation/results/phase2_{attack_type}"
        )
        
        if scenario:
            # Run specific scenario
            if scenario == "all_benign":
                result = evaluator.scenario1_all_benign()
            elif scenario == "pure_attack":
                result = evaluator.scenario2_pure_attack()
            elif scenario == "mixed_timeline":
                result = evaluator.scenario3_mixed_timeline()
            elif scenario == "stealth_slow":
                result = evaluator.scenario4_stealth_slow()
            else:
                raise HTTPException(status_code=400, detail="Invalid scenario")
            
            return {
                "phase": 2,
                "attack_type": attack_type,
                "scenario": scenario,
                "results": result,
                "timestamp": datetime.now().isoformat()
            }
        else:
            # Run all scenarios
            results = evaluator.run_all_scenarios()
            return {
                "phase": 2,
                "attack_type": attack_type,
                "results": results,
                "timestamp": datetime.now().isoformat()
            }
    except HTTPException:
        raise
    except Exception as e:
        logging.exception("Evaluation failed")
        raise HTTPException(status_code=500, detail="Evaluation failed") from e


@app.get("/api/evaluation/phase3/batch")
async def run_phase3_batch_test(
    attack_type: str = Query(..., description="Attack type: Syn, mitm_arp, or doh"),
    batch_size: int = Query(100, ge=1, le=1000, description="Number of flows to process"),
    test_type: str = Query("mixed", description="Test type: benign, attack, or mixed")
):
    """
    Phase 3: System-Level Batch Processing
    Tests end-to-end backend performance with batch predictions
    """
    try:
        # Use detection service for batch predictions
        attack_types = [attack_type] if attack_type != "all" else None
        
        detections = detection_service.generate_detections(
            num_flows=batch_size,
            attack_types=attack_types
        )
        
        metrics = detection_service.get_metrics()
        
        # Calculate batch statistics
        total_detections = len(detections)
        attack_count = sum(1 for d in detections if d['label'] == 'ATTACK')
        benign_count = sum(1 for d in detections if d['label'] == 'BENIGN')
        
        return {
            "phase": 3,
            "attack_type": attack_type,
            "test_type": test_type,
            "batch_size": batch_size,
            "results": {
                "total_processed": total_detections,
                "attacks_detected": attack_count,
                "benign_classified": benign_count,
                "detection_rate": attack_count / total_detections if total_detections > 0 else 0,
                "detections": detections,
                "metrics": metrics
            },
            "timestamp": datetime.now().isoformat()
        }
    except HTTPException:
        raise
    except Exception as e:
        logging.exception("Evaluation failed")
        raise HTTPException(status_code=500, detail="Evaluation failed") from e


@app.get("/api/evaluation/summary")
async def get_evaluation_summary():
    """Get summary of all available evaluation phases and attack types"""
    return {
        "phases": {
            "phase1": {
                "name": "Dataset-Level Evaluation",
                "description": "Classic ML metrics on test dataset",
                "metrics": ["accuracy", "precision", "recall", "F1", "confusion_matrix", "ROC-AUC"],
                "endpoint": "/api/evaluation/phase1/{attack_type}"
            },
            "phase2": {
                "name": "Scenario-Based Evaluation",
                "description": "Realistic traffic sequences over time",
                "scenarios": ["all_benign", "pure_attack", "mixed_timeline", "stealth_slow"],
                "endpoint": "/api/evaluation/phase2/{attack_type}"
            },
            "phase3": {
                "name": "System-Level Evaluation",
                "description": "End-to-end backend performance testing",
                "tests": ["benign_batch", "attack_batch", "mixed_batch", "performance"],
                "endpoint": "/api/evaluation/phase3/batch"
            }
        },
        "attack_types": ["Syn", "mitm_arp", "doh", "all"],
        "models_loaded": {
            "syn": models.syn_xgb is not None,
            "mitm": models.mitm_xgb is not None,
            "doh": models.doh_stacked_rf is not None
        }
    }

