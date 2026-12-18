import logging
from dataclasses import asdict
from typing import Annotated, Any, Optional

from fastapi import APIRouter, Body, Depends, HTTPException, WebSocket
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from starlette.websockets import WebSocketDisconnect

from backend import container
from backend.core.clock import utc_now
from backend.ids.detection.service import DetectionService
from backend.pentest.repository import ScanRepository
from backend.pentest.scanner_engine import is_available as scanner_is_available

from . import threat_intel
from .advisor import ThreatSummary, summarize_alerts, summarize_scans
from .alert_lookup import PushedAlerts, ReferenceResolver
from .conversation import ChatService, ChatSession, SessionRepository
from .explainability import ExplainabilityEngine
from .threat_catalog import ThreatLevel

logger = logging.getLogger(__name__)

router = APIRouter(tags=["chatbot"])

Sessions = Annotated[SessionRepository, Depends(container.chat_sessions)]
Chat = Annotated[ChatService, Depends(container.chat_service)]
Pushed = Annotated[PushedAlerts, Depends(container.pushed_alerts)]
References = Annotated[ReferenceResolver, Depends(container.reference_resolver)]
Detections = Annotated[DetectionService, Depends(container.detection_service)]
Scans = Annotated[ScanRepository, Depends(container.scan_repository)]

RECENT_ALERTS = 10
RECENT_SCANS = 3
BUSY_ALERT_COUNT = 5


class SecurityQuery(BaseModel):
    session_id: str
    query: str
    query_type: str = "general"
    context: Optional[dict[str, Any]] = None


class AdvisoryResponse(BaseModel):
    answer: str
    confidence: float
    references: list[str]
    recommended_actions: list[str]
    threat_level: ThreatLevel
    explainability: None = None
    explainability_enabled: bool = True


class RAGQueryRequest(BaseModel):
    query: str
    collections: Optional[list[str]] = None
    top_k: Optional[int] = None


class RAGSearchRequest(BaseModel):
    query: str
    collection: Optional[str] = None
    top_k: Optional[int] = None


class RAGIngestRequest(BaseModel):
    content: str
    source: str
    collection: Optional[str] = None
    metadata: Optional[dict[str, Any]] = None


def _session(session_id: str, sessions: Sessions) -> ChatSession:
    session = sessions.get(session_id)
    if session is None:
        raise HTTPException(status_code=404, detail="Session not found")
    return session


CurrentSession = Annotated[ChatSession, Depends(_session)]


def _recent_attacks(detections: DetectionService) -> list[dict[str, Any]]:
    return [item for item in detections.recent(RECENT_ALERTS) if item["label"] == "ATTACK"]


@router.post("/api/chatbot/alerts/store")
def store_alert(pushed: Pushed, alert: dict[str, Any] = Body(...)):
    return {"stored": pushed.add(alert)}


@router.get("/api/chatbot/alerts/{alert_id}")
def get_alert_for_chatbot(alert_id: str, references: References):
    alert = references.find_alert(alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")
    return alert


@router.get("/api/risk-insights")
def get_risk_insights(detections: Detections):
    alerts = _recent_attacks(detections)
    if any(alert["severity"] == "critical" for alert in alerts):
        level, score = "CRITICAL", 90
    elif len(alerts) > BUSY_ALERT_COUNT:
        level, score = "HIGH", 75
    else:
        level, score = "MODERATE", 65
    return {
        "risk_level": level,
        "score": score,
        "explanation": f"Based on recent alerts and threat analysis, your security risk is {level}",
        "recommendations": [
            "Review recent security alerts",
            "Update incident response procedures",
            "Schedule security assessment",
        ],
        "trend": "stable",
        "business_impact": "Medium - Could affect operations if not addressed",
    }


@router.get("/api/chatbot/health")
def health_check(detections: Detections):
    def status(is_available: bool) -> str:
        return "operational" if is_available else "degraded"

    return {
        "status": "healthy",
        "timestamp": utc_now(),
        "services": {
            "api": "operational",
            "rag": "operational",
            "ids": status(detections.has_models),
            "pentest": status(scanner_is_available()),
        },
    }


@router.post("/api/chatbot/sessions", response_model=ChatSession)
def create_session(sessions: Sessions, user_context: Optional[dict[str, Any]] = Body(None)):
    return sessions.create(user_context)


@router.post("/api/chatbot/query", response_model=AdvisoryResponse)
async def process_security_query(query: SecurityQuery, sessions: Sessions, chat: Chat):
    advisory = await chat.ask(_session(query.session_id, sessions), query.query, query.query_type)
    return asdict(advisory)


@router.get("/api/chatbot/sessions/{session_id}/integrate/ids")
def integrate_ids_alerts(session: CurrentSession, detections: Detections):
    alerts = _recent_attacks(detections)
    if not alerts:
        return {"message": "No recent IDS alerts found", "alerts": [], "analysis": None}
    return {
        "message": "IDS alerts integrated",
        "alert_count": len(alerts),
        "alerts": alerts[:3],
        "analysis": _analysis(summarize_alerts(alerts)),
    }


@router.get("/api/chatbot/sessions/{session_id}/integrate/pentest")
def integrate_pentest_scans(session: CurrentSession, scans: Scans):
    recent = scans.completed()[-RECENT_SCANS:][::-1]
    if not recent:
        return {"message": "No recent Pentest scans found", "scans": [], "analysis": None}
    return {
        "message": "Pentest scans integrated",
        "scan_count": len(recent),
        "scans": recent,
        "analysis": _analysis(summarize_scans(recent)),
    }


def _analysis(summary: ThreatSummary) -> dict[str, Any]:
    return asdict(summary)


@router.get("/api/chatbot/export/{session_id}")
def export_session_report(session: CurrentSession, format: str = "json"):
    if format != "json":
        return {"error": "Unsupported format"}
    return JSONResponse(
        session.model_dump(mode="json"),
        headers={"Content-Disposition": f"attachment; filename=aegis_advisory_{session.id}.json"},
    )


@router.post("/api/chatbot/rag/query")
async def rag_query(request: RAGQueryRequest):
    if not request.query:
        raise HTTPException(status_code=400, detail="Query required")
    try:
        engine = await container.rag_engine_async()
    except Exception as exc:
        logger.exception("The knowledge base is unavailable")
        raise HTTPException(status_code=500, detail="The knowledge base query failed") from exc
    return asdict(await engine.query(request.query, request.collections, request.top_k or 5))


@router.get("/api/chatbot/rag/stats")
def rag_stats():
    try:
        return {"collections": container.knowledge_base().get_collection_stats()}
    except Exception:
        logger.exception("Could not read the knowledge base")
        return {"collections": {}}


@router.post("/api/chatbot/rag/search")
def rag_search(request: RAGSearchRequest):
    try:
        knowledge = container.knowledge_base()
        return {"results": knowledge.retrieve(request.query, request.collection or "security", request.top_k or 10)}
    except Exception:
        logger.exception("The knowledge base search failed")
        return {"results": []}


@router.post("/api/chatbot/rag/ingest")
def rag_ingest(request: RAGIngestRequest):
    try:
        return container.knowledge_base().add_document(
            request.content, request.source, request.collection or "security", request.metadata
        )
    except Exception:
        logger.exception("Could not add the document")
        return {"error": "The document could not be added", "status": "failed"}


@router.get("/api/mitre/search")
def search_mitre_techniques(keyword: str):
    techniques = threat_intel.search_mitre(keyword)
    return {"keyword": keyword, "count": len(techniques), "techniques": techniques}


@router.get("/api/threat/ip/{ip_address}")
def get_ip_threat_intel(ip_address: str):
    return threat_intel.ip_reputation(ip_address)


@router.post("/api/explain/generate")
def generate_explanation(request: dict[str, Any]):
    return ExplainabilityEngine().generate_custom_explanation(
        data=request.get("data"),
        model_output=request.get("model_output"),
        feature_names=request.get("feature_names") or [],
        explanation_type=request.get("type", "lime"),
    )


@router.websocket("/ws/chatbot/{session_id}")
async def websocket_advisory(websocket: WebSocket, session_id: str):
    await websocket.accept()
    try:
        while True:
            message = await websocket.receive_json()
            if message.get("type") == "query":
                await websocket.send_json(await _answer_from_notes(message.get("content", "")))
    except WebSocketDisconnect:
        logger.debug("Chat socket %s closed", session_id)


async def _answer_from_notes(query: str) -> dict[str, Any]:
    try:
        response = asdict(await (await container.rag_engine_async()).query(query))
    except Exception:
        logger.exception("The knowledge base is unavailable")
        return {
            "type": "response",
            "content": "I ran into a problem answering that. Please try again.",
            "timestamp": utc_now(),
        }
    return {
        "type": "response",
        "content": response["answer"],
        **{key: response[key] for key in ("sources", "confidence", "timestamp", "retrieval_stats")},
    }
