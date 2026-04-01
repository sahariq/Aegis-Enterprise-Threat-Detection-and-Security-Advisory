# backend/chatbot/app.py

import os
import sys
import uuid
import json
import asyncio
import logging
from typing import List, Dict, Any, Optional
from datetime import datetime

from fastapi import FastAPI, WebSocket, HTTPException, Depends, Request, Body
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel
import uvicorn

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(__file__))))

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# =============================
# Create FastAPI app at the VERY TOP (before any @app decorators)
# =============================
app = FastAPI(
    title="Aegis Advisory Chatbot API",
    description="AI-powered security advisory with explainable AI (LIME/SHAP) and RAG capabilities",
    version="1.0.0",
    contact={
        "name": "Sahar",
        "email": "sahar@example.com",
        "url": "https://aegis-security.com"
    }
)


# =============================
# CORS middleware - Make sure this is more permissive for debugging
# =============================
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # In production, restrict to your domain
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Allow all origins for debugging
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# =============================
# Pydantic Models
# =============================
class ChatMessage(BaseModel):
    id: str
    session_id: str
    role: str
    content: str
    timestamp: datetime
    metadata: Optional[Dict[str, Any]] = None

    class Config:
        json_encoders = {
            datetime: lambda v: v.isoformat()
        }

class ChatSession(BaseModel):
    id: str
    user_context: Dict[str, Any]
    created_at: datetime
    messages: List[ChatMessage]
    metadata: Optional[Dict[str, Any]] = None

    class Config:
        json_encoders = {
            datetime: lambda v: v.isoformat()
        }

class SecurityQuery(BaseModel):
    session_id: str
    query: str
    query_type: str = "general"
    context: Optional[Dict[str, Any]] = None

class ExplainabilityOutput(BaseModel):
    explanation: str
    features: List[Dict[str, Any]]
    method: str
    timestamp: datetime

class AdvisoryResponse(BaseModel):
    answer: str
    confidence: float
    references: List[str]
    recommended_actions: List[str]
    explainability: Optional[ExplainabilityOutput] = None
    explainability_enabled: bool = True

class ThreatAnalysis(BaseModel):
    summary: str
    threat_level: str
    recommendations: List[str]
    alert_count: int = 0

class RAGQueryRequest(BaseModel):
    query: str
    collections: Optional[List[str]] = None
    top_k: Optional[int] = 5

class RAGSearchRequest(BaseModel):
    query: str
    collection: Optional[str] = "security"
    top_k: Optional[int] = 10

class RAGIngestRequest(BaseModel):
    content: str
    source: str
    collection: Optional[str] = "security"
    metadata: Optional[Dict[str, Any]] = None

# =============================
# Try to import modules with error handling
# =============================
try:
    from backend.chatbot.advisor import SecurityAdvisor
    from backend.chatbot.explainability import ExplainabilityEngine
    from backend.chatbot.threat_intel import ThreatIntelligence
    from backend.chatbot.integration import IDSIntegrator, PentestIntegrator
    from backend.chatbot.rag_engine import get_rag_engine
    from backend.chatbot.knowledge_base import get_knowledge_base
    
    # Initialize modules
    advisor = SecurityAdvisor()
    explainability_engine = ExplainabilityEngine()
    threat_intel = ThreatIntelligence()
    ids_integrator = IDSIntegrator()
    pentest_integrator = PentestIntegrator()
    logger.info("All modules imported successfully")
    
except Exception as e:
    logger.error(f"Failed to import modules: {e}")
    # Create mock objects for testing
    class MockAdvisor:
        async def analyze_threat(self, query="", context=None, **kwargs):
            return AdvisoryResponse(
                answer=self._generate_advisory(query),
                confidence=0.75,
                references=["MITRE ATT&CK", "NIST CSF", "OWASP"],
                recommended_actions=["Review security logs", "Update IDS rules", "Check firewall configuration"]
            )
        def _generate_advisory(self, query: str) -> str:
            q = query.lower()
            if "tls" in q or "ssl" in q or "renegotiation" in q:
                return ("**TLS/SSL Renegotiation Attack**\n\nThis attack exploits the TLS renegotiation handshake to inject "
                        "plaintext into an encrypted session (CVE-2009-3555). An attacker can prepend arbitrary data to a "
                        "legitimate HTTPS request.\n\n**Mitigations:**\n- Disable TLS renegotiation on your server\n"
                        "- Apply RFC 5746 (Secure Renegotiation extension)\n- Update OpenSSL/TLS libraries\n"
                        "- Use TLS 1.3 which removes renegotiation entirely\n\n**MITRE:** T1557 (Adversary-in-the-Middle)")
            elif "ddos" in q or "flood" in q:
                return "**DDoS Attack Detected**\n\nRecommend rate limiting, upstream filtering, and CDN protection."
            elif "sql" in q or "injection" in q:
                return "**SQL Injection**\n\nUse parameterized queries, input validation, and WAF rules."
            else:
                return (f"**Security Advisory**\n\nRegarding: {query}\n\n"
                        "Recommend reviewing your security posture, checking IDS alerts, and consulting the MITRE ATT&CK framework.")
        async def provide_policy_advice(self, **kwargs):
            return AdvisoryResponse(answer="Mock policy advice", confidence=0.5, references=[], recommended_actions=[])
        async def general_advice(self, query):
            return AdvisoryResponse(answer=f"Mock advice for: {query}", confidence=0.5, references=[], recommended_actions=[])
        async def analyze_ids_alerts(self, alerts):
            return ThreatAnalysis(summary="Mock analysis", threat_level="LOW", recommendations=[], alert_count=len(alerts))
        async def generate_security_report(self, session):
            return {"report": "Mock report"}
    
    class MockExplainability:
        def generate_explanation(self, **kwargs):
            return ExplainabilityOutput(explanation="Mock explanation", features=[], method="lime", timestamp=datetime.utcnow())
        def generate_custom_explanation(self, **kwargs):
            return {"explanation": "Mock custom explanation"}
    
    class MockThreatIntel:
        def search_mitre_techniques(self, keyword):
            return []
        async def check_ip_reputation(self, ip):
            return {"ip": ip, "reputation": "unknown"}
        async def map_to_mitre(self, query):
            return AdvisoryResponse(answer="MITRE mapping", confidence=0.5, references=[], recommended_actions=[])
        async def get_ip_intelligence(self, ip):
            return {"ip": ip, "intel": "No data"}
    
    class MockIDSIntegrator:
        async def get_recent_alerts(self, limit=10):
            return []
        def check_connection(self):
            return False
    
    class MockPentestIntegrator:
        async def get_recent_results(self, limit=5):
            return []
        def check_connection(self):
            return False
    
    advisor = MockAdvisor()
    explainability_engine = MockExplainability()
    threat_intel = MockThreatIntel()
    ids_integrator = MockIDSIntegrator()
    pentest_integrator = MockPentestIntegrator()
    
    # Mock RAG functions
    async def mock_rag_query(user_query, collections=None, top_k=5):
        class MockResponse:
            def __init__(self):
                self.answer = f"Mock answer for: {user_query}"
                self.sources = []
                self.confidence = 0.5
                self.retrieval_stats = {}
                self.timestamp = datetime.utcnow()
        return MockResponse()
    
    def get_rag_engine():
        class MockRAGEngine:
            async def query(self, user_query, collections=None, top_k=5):
                return await mock_rag_query(user_query, collections, top_k)
        return MockRAGEngine()
    
    def get_knowledge_base():
        class MockKnowledgeBase:
            def get_collection_stats(self):
                return {}
            def retrieve(self, query, collection="security", top_k=10):
                return []
            def add_document(self, content, source, collection="security", metadata=None):
                return {"id": str(uuid.uuid4()), "status": "added"}
        return MockKnowledgeBase()

# =============================
# In-memory storage (for demo)
# =============================
chat_sessions = {}

# Shared alert store — populated by the IDS backend via POST /api/chatbot/alerts/store
# Allows chatbot to look up full alert data by ID
alert_store: Dict[str, Any] = {}


@app.post("/api/chatbot/alerts/store")
async def store_alert(alert: Dict[str, Any] = Body(...)):
    """IDS backend pushes alerts here so chatbot can look them up by ID."""
    alert_id = alert.get("id")
    if alert_id:
        alert_store[alert_id] = alert
        # Keep store bounded to last 500 alerts
        if len(alert_store) > 500:
            oldest = list(alert_store.keys())[0]
            del alert_store[oldest]
    return {"stored": bool(alert_id)}


@app.get("/api/chatbot/alerts/{alert_id}")
async def get_alert_for_chatbot(alert_id: str):
    """Look up a full alert by ID from the IDS backend."""
    # Check local store first (populated by store endpoint)
    if alert_id in alert_store:
        return alert_store[alert_id]
    # Proxy to IDS backend
    try:
        import httpx
        async with httpx.AsyncClient(timeout=3) as client:
            r = await client.get(f"http://localhost:8000/api/alerts/{alert_id}")
            if r.status_code == 200:
                data = r.json()
                alert_store[alert_id] = data  # cache it
                return data
    except Exception as e:
        logger.warning(f"IDS alert lookup failed: {e}")
    raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")

# =============================
# Add a debug middleware to log all requests
# =============================
@app.middleware("http")
async def log_requests(request: Request, call_next):
    logger.info(f"Request: {request.method} {request.url.path}")
    response = await call_next(request)
    logger.info(f"Response status: {response.status_code}")
    return response

# =============================
# Root endpoint
# =============================
@app.get("/")
async def root():
    """Root endpoint with system information"""
    return {
        "system": "Aegis Advisory Chatbot",
        "module": "Module 3: Advisory Chatbot",
        "version": "1.0.0",
        "developer": "Sahar",
        "supervisor": "Dr. Sana Aurangzeb",
        "university": "National University of Computer and Emerging Sciences",
        "year": "2025-2026",
        "status": "running",
        "endpoints": [
            "/",
            "/api/risk-insights",
            "/api/chatbot/health",
            "/api/chatbot/sessions",
            "/api/chatbot/query",
            "/api/chatbot/rag/query",
            "/api/chatbot/rag/stats",
            "/api/chatbot/rag/search",
            "/api/chatbot/rag/ingest",
            "/api/chatbot/sessions/{session_id}/integrate/ids",
            "/api/chatbot/sessions/{session_id}/integrate/pentest",
            "/api/mitre/search",
            "/api/threat/ip/{ip_address}",
            "/api/explain/generate",
            "/api/chatbot/export/{session_id}",
            "/ws/chatbot/{session_id}"
        ],
        "capabilities": [
            "Explainable AI Advisory (LIME/SHAP)",
            "MITRE ATT&CK Integration",
            "Threat Intelligence (AbuseIPDB)",
            "IDS Alert Integration",
            "Pentest Result Integration",
            "Security Policy Recommendations",
            "RAG-based Security Knowledge Base"
        ],
        "documentation": "See project thesis for details"
    }

# =============================
# Simple test endpoint to verify API is working
# =============================
@app.get("/api/test")
async def test_endpoint():
    """Simple test endpoint to verify API is accessible"""
    return {"message": "API is working", "timestamp": datetime.utcnow().isoformat()}

# =============================
# Risk Insights Endpoint
# =============================
@app.get("/api/risk-insights")
async def get_risk_insights() -> Dict[str, Any]:
    """Get overall security risk assessment"""
    risk_level = "MODERATE"
    score = 65
    
    try:
        # Try to get real alerts if available
        if hasattr(ids_integrator, 'get_recent_alerts'):
            try:
                recent_alerts = await ids_integrator.get_recent_alerts(limit=10)
                if recent_alerts:
                    critical_count = sum(1 for a in recent_alerts if a.get("severity") == "critical")
                    if critical_count > 0:
                        risk_level = "CRITICAL"
                        score = 90
                    elif len(recent_alerts) > 5:
                        risk_level = "HIGH"
                        score = 75
            except Exception as e:
                logger.warning(f"Could not analyze IDS alerts: {e}")
    except Exception as e:
        logger.warning(f"Risk insights error: {e}")
    
    return {
        "risk_level": risk_level,
        "score": score,
        "explanation": f"Based on recent alerts and threat analysis, your security risk is {risk_level}",
        "recommendations": [
            "Review recent security alerts",
            "Update incident response procedures",
            "Schedule security assessment"
        ],
        "trend": "stable",
        "business_impact": "Medium - Could affect operations if not addressed"
    }

# =============================
# Health check endpoint
# =============================
@app.get("/api/chatbot/health")
async def health_check():
    """Health check endpoint"""
    ids_ok = False
    pentest_ok = False
    
    try:
        if hasattr(ids_integrator, 'check_connection'):
            ids_ok = ids_integrator.check_connection()
    except Exception as e:
        logger.warning(f"IDS health check failed: {e}")
    
    try:
        if hasattr(pentest_integrator, 'check_connection'):
            pentest_ok = pentest_integrator.check_connection()
    except Exception as e:
        logger.warning(f"Pentest health check failed: {e}")
    
    return {
        "status": "healthy",
        "timestamp": datetime.utcnow().isoformat(),
        "services": {
            "api": "operational",
            "rag": "operational",
            "ids": "operational" if ids_ok else "degraded",
            "pentest": "operational" if pentest_ok else "degraded"
        }
    }

# =============================
# Session endpoints
# =============================
@app.post("/api/chatbot/sessions")
async def create_session(user_context: Optional[Dict[str, Any]] = Body(None)):
    """Create a new advisory session"""
    session_id = str(uuid.uuid4())
    
    session = ChatSession(
        id=session_id,
        user_context=user_context or {},
        created_at=datetime.utcnow(),
        messages=[],
        metadata={
            "system_info": "Aegis Advisory Chatbot v1.0",
            "developer": "Sahar",
            "project": "Module 3: Advisory Chatbot",
            "university": "NUCES Islamabad"
        }
    )
    
    chat_sessions[session_id] = session
    
    # Add welcome message
    welcome_msg = ChatMessage(
        id=str(uuid.uuid4()),
        session_id=session_id,
        role="assistant",
        content="Welcome to Aegis Security Advisory. How can I help you with your security concerns?",
        timestamp=datetime.utcnow(),
        metadata={
            "type": "welcome",
            "suggestions": [
                "Explain recent IDS alert",
                "Check IP reputation",
                "MITRE ATT&CK analysis",
                "Security policy advice"
            ]
        }
    )
    
    session.messages.append(welcome_msg)
    return session

# =============================
# Query endpoint (simplified for now)
# =============================
@app.post("/api/chatbot/query")
async def process_security_query(query: SecurityQuery):
    """Process security query"""
    if query.session_id not in chat_sessions:
        raise HTTPException(status_code=404, detail="Session not found")
    
    session = chat_sessions[query.session_id]
    
    # Add user query to session
    user_msg = ChatMessage(
        id=str(uuid.uuid4()),
        session_id=query.session_id,
        role="user",
        content=query.query,
        timestamp=datetime.utcnow(),
        metadata={"query_type": query.query_type}
    )
    session.messages.append(user_msg)
    
    # Build context from recent session history so follow-up questions work
    recent_messages = session.messages[-6:]  # last 3 exchanges
    history_context = "\n".join(
        f"{m.role.upper()}: {m.content[:300]}"
        for m in recent_messages
        if m.role in ("user", "assistant")
    )

    # Detect if user pasted an alert ID — look it up from detection/live endpoint
    import re as _re
    # Match IDs like Syn_742_1774965452_142, kitsune_1086_..., doh_1149_...
    alert_id_match = _re.search(r'\b([A-Za-z][A-Za-z0-9_\-]{5,})\b', query.query)
    alert_data_str = ""
    found_alert = None

    if alert_id_match:
        candidate_id = alert_id_match.group(1)
        # 0. Check if it's a pentest scan
        if candidate_id.startswith("scan-"):
            try:
                import httpx
                async with httpx.AsyncClient(timeout=3) as client:
                    r = await client.get(f"http://localhost:8000/api/pentest/results/{candidate_id}")
                    if r.status_code == 200:
                        scan_data = r.json()
                        target = scan_data.get("target", "unknown")
                        status = scan_data.get("status", "unknown")
                        hosts = scan_data.get("result", {}).get("hosts", [])
                        ports_info = []
                        total_vulns = 0
                        for h in hosts:
                            for p in h.get("ports", []):
                                ports_info.append(f"{p.get('port')}/{p.get('protocol')} ({p.get('service')})")
                                total_vulns += len(p.get("vulnerabilities", []))
                        
                        ports_str = ", ".join(ports_info) if ports_info else "No open ports"
                        alert_data_str = f"[PENTEST SCAN: {candidate_id}] Target: {target} | Status: {status} | Open Ports: {ports_str} | Vulnerabilities: {total_vulns}."
            except Exception as e:
                logger.warning(f"Pentest lookup failed: {e}")
        
        # 1. Check local store (if not handled above)
        if not alert_data_str:
            found_alert = alert_store.get(candidate_id)
            if not found_alert:
                # 2. Try /api/detection/live — scan recent detections for matching ID
                try:
                    import httpx
                    async with httpx.AsyncClient(timeout=3) as client:
                        # Try larger limit to find older alerts
                        r = await client.get("http://localhost:8000/api/detection/live?limit=500")
                        if r.status_code == 200:
                            data = r.json()
                            dets = data.get("detections", data) if isinstance(data, dict) else data
                            # Cache all of them while we're at it
                            for d in dets:
                                did = d.get("id")
                                if did and did not in alert_store:
                                    alert_store[did] = d
                            found_alert = alert_store.get(candidate_id)
                except Exception as e:
                    logger.warning(f"Detection lookup failed: {e}")
        if not found_alert:
            # 3. Fallback: try /api/alerts/{id}
            try:
                import httpx
                async with httpx.AsyncClient(timeout=2) as client:
                    r = await client.get(f"http://localhost:8000/api/alerts/{candidate_id}")
                    if r.status_code == 200:
                        a = r.json()
                        if not a.get("error"):
                            found_alert = a
                            alert_store[candidate_id] = a
            except Exception:
                pass

    if found_alert:
        ts = found_alert.get("timestamp", "")
        if hasattr(ts, "isoformat"):
            ts = ts.isoformat()
        score = found_alert.get("score", found_alert.get("confidence", 0))
        try:
            pct = f"{int(float(score) * 100)}%" if float(score) <= 1 else f"{int(float(score))}%"
        except Exception:
            pct = "N/A"
        label = found_alert.get("label", "ATTACK")
        if label == "BENIGN":
            label = "BENIGN"
        alert_data_str = (
            f"{ts}\t"
            f"{found_alert.get('src_ip','?')}:{found_alert.get('src_port','?')}\t"
            f"{found_alert.get('dst_ip','?')}:{found_alert.get('dst_port','?')}\t"
            f"{found_alert.get('proto', found_alert.get('protocol','TCP'))}\t"
            f"{found_alert.get('attack_type', found_alert.get('label','Unknown'))}\t"
            f"{found_alert.get('severity','unknown')}\t{pct}\t{label}"
        )

    # Build enriched query for the advisor
    enriched_query = query.query
    if alert_data_str:
        # Strip the ID from the user query and prepend the full alert line
        user_question = _re.sub(r'\b' + _re.escape(alert_id_match.group(1)) + r'\b', '', query.query).strip()
        user_question = user_question or "explain this"
        enriched_query = f"{alert_data_str}  {user_question}"
    elif history_context:
        # Only enrich short follow-up questions, not ones that already contain alert data
        follow_up_words = ["what", "why", "how", "explain", "tell", "describe", "more",
                           "that", "this", "log", "alert", "remedi", "fix", "sever", "step"]
        is_short = len(query.query.split()) < 12
        is_followup = any(w in query.query.lower() for w in follow_up_words)
        has_alert_in_history = any(
            _re.search(r'\d+\.\d+\.\d+\.\d+', m.content)
            for m in session.messages[-6:]
            if m.role == "user"
        )
        if is_short and is_followup and has_alert_in_history:
            enriched_query = f"{history_context}\n\nFOLLOW-UP: {query.query}"

    # Use the advisor to generate a real response
    try:
        advisory = await advisor.analyze_threat(enriched_query, context=query.context)
        response = AdvisoryResponse(
            answer=advisory.answer,
            confidence=advisory.confidence,
            references=advisory.references,
            recommended_actions=advisory.recommended_actions,
            explainability_enabled=True
        )
    except Exception as e:
        logger.error(f"Advisor error: {e}")
        response = AdvisoryResponse(
            answer=f"I encountered an error processing your request: {str(e)}",
            confidence=0.0,
            references=[],
            recommended_actions=[],
            explainability_enabled=False
        )
    
    # Add to session
    advisor_msg = ChatMessage(
        id=str(uuid.uuid4()),
        session_id=query.session_id,
        role="assistant",
        content=response.answer,
        timestamp=datetime.utcnow(),
        metadata={
            "confidence": response.confidence,
            "references": response.references,
            "actions": response.recommended_actions
        }
    )
    session.messages.append(advisor_msg)
    
    return response

# =============================
# RAG Endpoints (simplified)
# =============================
# In backend/chatbot/app.py, find the rag_query function (around line 250)
# Replace it with this:

@app.post("/api/chatbot/rag/query")
async def rag_query(request: RAGQueryRequest):
    """Query the RAG knowledge base"""
    if not request.query:
        raise HTTPException(status_code=400, detail="Query required")
    
    try:
        rag_engine = get_rag_engine()
        response = await rag_engine.query(
            user_query=request.query,
            collections=request.collections,
            top_k=request.top_k or 5
        )
        
        # The response is already a RAGResponse object with string timestamp
        # FastAPI will automatically convert it to JSON if we return it directly
        # But to be safe, we can return it as a dict
        return {
            "answer": response.answer,
            "sources": response.sources,
            "query": response.query,
            "timestamp": response.timestamp,  # This is already a string
            "confidence": response.confidence,
            "retrieval_stats": response.retrieval_stats
        }
        
    except Exception as e:
        import traceback
        error_detail = {
            "error": str(e),
            "traceback": traceback.format_exc()
        }
        logger.error(f"RAG query error: {error_detail}")
        return JSONResponse(
            status_code=500,
            content=error_detail
        )
        
@app.get("/api/chatbot/rag/stats")
async def rag_stats():
    """Get statistics about RAG collections"""
    try:
        kb = get_knowledge_base()
        stats = kb.get_collection_stats()
        return {"collections": stats}
    except Exception as e:
        logger.error(f"RAG stats error: {e}")
        return {"collections": {}}

@app.post("/api/chatbot/rag/search")
async def rag_search(request: RAGSearchRequest):
    """Search the RAG knowledge base"""
    try:
        kb = get_knowledge_base()
        results = kb.retrieve(
            query=request.query,
            collection=request.collection or "security",
            top_k=request.top_k or 10
        )
        return {"results": results}
    except Exception as e:
        logger.error(f"RAG search error: {e}")
        return {"results": []}

@app.post("/api/chatbot/rag/ingest")
async def rag_ingest(request: RAGIngestRequest):
    """Ingest a document into the RAG knowledge base"""
    try:
        kb = get_knowledge_base()
        result = kb.add_document(
            content=request.content,
            source=request.source,
            collection=request.collection or "security",
            metadata=request.metadata
        )
        return result
    except Exception as e:
        logger.error(f"RAG ingest error: {e}")
        return {"error": str(e), "status": "failed"}

# =============================
# Integration endpoints (simplified)
# =============================
@app.get("/api/chatbot/sessions/{session_id}/integrate/ids")
async def integrate_ids_alerts(session_id: str):
    """Integrate recent IDS alerts into chat session"""
    if session_id not in chat_sessions:
        raise HTTPException(status_code=404, detail="Session not found")
    
    try:
        alerts = await ids_integrator.get_recent_alerts(limit=10)
    except Exception as e:
        logger.error(f"IDS integration error: {e}")
        alerts = []
    
    if not alerts:
        return {"message": "No recent IDS alerts found", "alerts": [], "analysis": None}
    
    try:
        analysis = await advisor.analyze_ids_alerts(alerts)
        analysis_dict = analysis.dict() if hasattr(analysis, 'dict') else {"summary": "Analysis complete"}
    except Exception as e:
        logger.error(f"IDS analysis error: {e}")
        analysis_dict = {"summary": f"Analysis error: {str(e)}"}
    
    return {
        "message": "IDS alerts integrated",
        "alert_count": len(alerts),
        "alerts": alerts[:3],  # Return only first 3 to avoid large response
        "analysis": analysis_dict
    }

@app.get("/api/chatbot/sessions/{session_id}/integrate/pentest")
async def integrate_pentest_scans(session_id: str):
    """Integrate recent Pentest scans into chat session"""
    if session_id not in chat_sessions:
        raise HTTPException(status_code=404, detail="Session not found")
    
    try:
        scans = await pentest_integrator.get_recent_results(limit=3)
    except Exception as e:
        logger.error(f"Pentest integration error: {e}")
        scans = []
    
    if not scans:
        return {"message": "No recent Pentest scans found", "scans": [], "analysis": None}
    
    try:
        analysis = await advisor.analyze_pentest_results(scans)
        analysis_dict = analysis.dict() if hasattr(analysis, 'dict') else {"summary": "Analysis complete"}
    except Exception as e:
        logger.error(f"Pentest analysis error: {e}")
        analysis_dict = {"summary": f"Analysis error: {str(e)}"}
    
    return {
        "message": "Pentest scans integrated",
        "scan_count": len(scans),
        "scans": scans[:3],
        "analysis": analysis_dict
    }

# =============================
# MITRE and Threat Intel endpoints
# =============================
@app.get("/api/mitre/search")
async def search_mitre_techniques(keyword: str):
    """Search MITRE ATT&CK techniques"""
    try:
        techniques = threat_intel.search_mitre_techniques(keyword)
        return {
            "keyword": keyword,
            "count": len(techniques),
            "techniques": techniques
        }
    except Exception as e:
        logger.error(f"MITRE search error: {e}")
        return {"keyword": keyword, "count": 0, "techniques": []}

@app.get("/api/threat/ip/{ip_address}")
async def get_ip_threat_intel(ip_address: str):
    """Get threat intelligence for IP address"""
    try:
        intel = await threat_intel.get_ip_intelligence(ip_address)
        return intel
    except Exception as e:
        logger.error(f"IP threat intel error: {e}")
        return {"ip": ip_address, "error": str(e), "intel": {}}

# =============================
# Explainability endpoint
# =============================
@app.post("/api/explain/generate")
async def generate_explanation(request: Dict[str, Any]):
    """Generate explanation for a security decision"""
    try:
        explanation = explainability_engine.generate_custom_explanation(
            data=request.get("data"),
            model_output=request.get("model_output"),
            feature_names=request.get("feature_names", []),
            explanation_type=request.get("type", "lime")
        )
        return explanation
    except Exception as e:
        logger.error(f"Explanation generation error: {e}")
        return {"explanation": f"Error generating explanation: {str(e)}", "features": []}

# =============================
# Export endpoint
# =============================
@app.get("/api/chatbot/export/{session_id}")
async def export_session_report(session_id: str, format: str = "json"):
    """Export chat session as report"""
    if session_id not in chat_sessions:
        raise HTTPException(status_code=404, detail="Session not found")
    
    session = chat_sessions[session_id]
    
    if format == "json":
        return JSONResponse(
            content=json.loads(session.json()),
            media_type="application/json",
            headers={
                "Content-Disposition": f"attachment; filename=aegis_advisory_{session_id}.json"
            }
        )
    
    return {"error": "Unsupported format"}

# =============================
# WebSocket for real-time advisory
# =============================
@app.websocket("/ws/chatbot/{session_id}")
async def websocket_advisory(websocket: WebSocket, session_id: str):
    await websocket.accept()
    logger.info(f"WebSocket connection established for session {session_id}")
    try:
        while True:
            data = await websocket.receive_json()
            logger.info(f"WebSocket received: {data}")
            if data.get("type") == "query":
                user_query = data.get("content", "")
                try:
                    # Use the RAG engine for real answers
                    rag_engine = get_rag_engine()
                    response = await rag_engine.query(
                        user_query=user_query,
                        collections=None,
                        top_k=5
                    )
                    await websocket.send_json({
                        "type": "response",
                        "content": response.answer,
                        "sources": response.sources,
                        "confidence": response.confidence,
                        "timestamp": response.timestamp,
                        "retrieval_stats": response.retrieval_stats
                    })
                except Exception as e:
                    logger.error(f"WebSocket RAG error: {e}")
                    await websocket.send_json({
                        "type": "response",
                        "content": f"Error: {str(e)}",
                        "timestamp": datetime.utcnow().isoformat()
                    })
    except Exception as e:
        logger.error(f"WebSocket error: {e}")
    finally:
        await websocket.close()

# =============================
# Main entry point
# =============================
if __name__ == "__main__":
    chatbot_host = os.getenv("CHATBOT_HOST", "0.0.0.0")  # Changed to 0.0.0.0 for external access
    chatbot_port = int(os.getenv("CHATBOT_PORT", "8002"))
    chatbot_reload = os.getenv("CHATBOT_RELOAD", "true").lower() == "true"
    
    logger.info(f"Starting Aegis Chatbot on {chatbot_host}:{chatbot_port}")
    uvicorn.run(
        "backend.chatbot.app:app", 
        host=chatbot_host, 
        port=chatbot_port, 
        reload=chatbot_reload,
        log_level="info"
    )