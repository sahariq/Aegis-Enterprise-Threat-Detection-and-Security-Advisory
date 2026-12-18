import logging
import re
import uuid
from datetime import datetime, timezone
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field

from .advisor import FOLLOW_UP, Advisory, SecurityAdvisor
from .alert_lookup import ReferenceResolver

logger = logging.getLogger(__name__)

HISTORY_MESSAGES = 6
HISTORY_CHARACTERS = 300
FOLLOW_UP_MAX_WORDS = 12

_FOLLOW_UP_WORDS = re.compile(
    "who|where|what|why|how|explain|tell|describe|more|that|this|log|alert|remedi|fix|sever|step|source|attack|mitre|block",
    re.IGNORECASE,
)
_IP_ADDRESS = re.compile(r"\d+\.\d+\.\d+\.\d+")

_WELCOME = "Welcome to Aegis Security Advisory. How can I help you with your security concerns?"
_SUGGESTIONS = [
    "Explain recent IDS alert",
    "Check IP reputation",
    "MITRE ATT&CK analysis",
    "Security policy advice",
]
_SESSION_INFO = {
    "system_info": "Aegis Advisory Chatbot v1.0",
    "developer": "Sahar",
    "project": "Module 3: Advisory Chatbot",
    "university": "NUCES Islamabad",
}


def _new_id() -> str:
    return str(uuid.uuid4())


def _now() -> datetime:
    return datetime.now(timezone.utc)


class ChatMessage(BaseModel):
    id: str = Field(default_factory=_new_id)
    session_id: str
    role: Literal["user", "assistant"]
    content: str
    timestamp: datetime = Field(default_factory=_now)
    metadata: dict[str, Any] = Field(default_factory=dict)


class ChatSession(BaseModel):
    id: str = Field(default_factory=_new_id)
    user_context: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=_now)
    messages: list[ChatMessage] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=lambda: dict(_SESSION_INFO))

    def add(self, role: Literal["user", "assistant"], content: str, **metadata: Any) -> None:
        self.messages.append(ChatMessage(session_id=self.id, role=role, content=content, metadata=metadata))


class SessionRepository:
    def __init__(self) -> None:
        self._sessions: dict[str, ChatSession] = {}

    def create(self, user_context: Optional[dict[str, Any]] = None) -> ChatSession:
        session = ChatSession(user_context=user_context or {})
        session.add("assistant", _WELCOME, type="welcome", suggestions=_SUGGESTIONS)
        self._sessions[session.id] = session
        return session

    def get(self, session_id: str) -> Optional[ChatSession]:
        return self._sessions.get(session_id)


class ChatService:
    def __init__(self, advisor: SecurityAdvisor, references: ReferenceResolver):
        self._advisor = advisor
        self._references = references

    async def ask(self, session: ChatSession, query: str, query_type: str) -> Advisory:
        enriched, details = self._enrich(session, query)
        session.add("user", query, query_type=query_type, **details)
        try:
            advisory = await self._advisor.analyze_threat(enriched)
        except Exception:
            logger.exception("The advisor could not answer")
            advisory = Advisory("I ran into a problem answering that. Please try again.", 0.0, [], [])
        session.add(
            "assistant",
            advisory.answer,
            confidence=advisory.confidence,
            references=advisory.references,
            actions=advisory.recommended_actions,
        )
        return advisory

    def _enrich(self, session: ChatSession, query: str) -> tuple[str, dict[str, Any]]:
        reference = self._references.resolve(query)
        if reference:
            question = query.replace(reference.id, "").strip() or "explain this"
            return f"{reference.description}  {question}", {"reference": reference.description}

        recent = session.messages[-HISTORY_MESSAGES:]
        history = [(message.role, message.metadata.get("reference", message.content)) for message in recent]
        mentions_alert = any(role == "user" and _IP_ADDRESS.search(text) for role, text in history)
        if mentions_alert and len(query.split()) < FOLLOW_UP_MAX_WORDS and _FOLLOW_UP_WORDS.search(query):
            transcript = "\n".join(f"{role.upper()}: {text[:HISTORY_CHARACTERS]}" for role, text in history)
            return f"{transcript}\n\n{FOLLOW_UP} {query}", {}
        return query, {}
