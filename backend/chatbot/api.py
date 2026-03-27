# backend/chatbot/api.py
"""
Aegis Chatbot API Router - Phase 5.1
Exposes the ChatbotEngine via FastAPI routes.
"""
from fastapi import APIRouter, HTTPException, Depends
from typing import List, Dict, Any, Optional
import uuid
from datetime import datetime

from .models import SecurityQuery, AdvisoryResponse, ChatMessage, ChatSession
from .engine import ChatbotEngine

router = APIRouter(prefix="/api/chatbot", tags=["chatbot"])

# Initialize engine
engine = ChatbotEngine()

# In-memory session store (move to Redis/DB in 5.3)
sessions: Dict[str, ChatSession] = {}

@router.post("/sessions", response_model=ChatSession)
async def create_session(context: Optional[Dict[str, Any]] = None):
    """ Start a new chatbot session """
    session_id = str(uuid.uuid4())
    session = ChatSession(
        id=session_id,
        user_context=context or {},
        created_at=datetime.utcnow(),
        messages=[]
    )
    
    # Add initial system welcome
    welcome = ChatMessage(
        session_id=session_id,
        role="assistant",
        content="Hello! I am Aegis, your Enterprise Security Assistant. How can I help you with your security posture today?"
    )
    session.messages.append(welcome)
    sessions[session_id] = session
    return session

@router.post("/query", response_model=AdvisoryResponse)
async def ask_question(query: SecurityQuery):
    """ Ask the security assistant a question """
    if query.session_id not in sessions:
        # Fallback: create session if missing
        session = await create_session(query.context)
        query.session_id = session.id
    else:
        session = sessions[query.session_id]

    # Record user message
    user_msg = ChatMessage(
        session_id=query.session_id,
        role="user",
        content=query.query
    )
    session.messages.append(user_msg)

    # Convert session history to LangChain format if needed
    # For now, we'll just pass the input
    response = await engine.chat(query.query)
    
    # Record assistant response
    assistant_msg = ChatMessage(
        session_id=query.session_id,
        role="assistant",
        content=response.answer,
        metadata={
            "confidence": response.confidence,
            "threat_level": response.threat_level
        }
    )
    session.messages.append(assistant_msg)
    
    return response

@router.get("/sessions/{session_id}", response_model=ChatSession)
async def get_session(session_id: str):
    """ Retrieve session history """
    if session_id not in sessions:
        raise HTTPException(status_code=404, detail="Session not found")
    return sessions[session_id]
