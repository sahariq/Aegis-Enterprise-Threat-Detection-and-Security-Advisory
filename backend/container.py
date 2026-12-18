"""Composition root: the only place where services are created and connected."""

import asyncio
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from backend.chatbot.advisor import SecurityAdvisor
from backend.chatbot.alert_lookup import PushedAlerts, ReferenceResolver
from backend.chatbot.conversation import ChatService, SessionRepository
from backend.core.firewall import configured_firewall
from backend.core.singleton import singleton
from backend.ids.alerts.mitigation import MitigationRepository
from backend.ids.alerts.sources import AlertSource, configured_source, seed_alerts
from backend.ids.analytics.history import AlertHistory
from backend.ids.detection.service import DetectionService
from backend.ids.engine.correlation import CorrelationEngine
from backend.llm import LLMChain, configured_providers
from backend.pentest.firewall_policy import FirewallPolicyService
from backend.pentest.matcher import VulnerabilityMatcher
from backend.pentest.repository import RecordRepository, ScanRepository
from backend.pentest.scan_service import ScanService
from backend.pentest.vulnerability_advisor import VulnerabilityAdvisor

if TYPE_CHECKING:
    from backend.chatbot.knowledge_base import RAGKnowledgeBase
    from backend.chatbot.rag_engine import RAGEngine


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


@singleton
def llm() -> LLMChain:
    return LLMChain(configured_providers())


@singleton
def scan_repository() -> ScanRepository:
    return ScanRepository()


@singleton
def policy_repository() -> RecordRepository:
    return RecordRepository()


@singleton
def vulnerability_matcher() -> VulnerabilityMatcher:
    return VulnerabilityMatcher()


@singleton
def scan_service() -> ScanService:
    return ScanService(scan_repository(), vulnerability_matcher)


@singleton
def firewall_policy_service() -> FirewallPolicyService:
    return FirewallPolicyService(policy_repository(), configured_firewall)


@singleton
def vulnerability_advisor() -> VulnerabilityAdvisor:
    return VulnerabilityAdvisor(llm())


@singleton
def detection_service() -> DetectionService:
    return DetectionService(enrich=CorrelationEngine(scan_repository()).enrich_alert)


@singleton
def alert_source() -> AlertSource:
    return configured_source()


@singleton
def alert_history() -> AlertHistory:
    return AlertHistory()


@singleton
def mitigation_repository() -> MitigationRepository:
    return MitigationRepository()


@singleton
def pushed_alerts() -> PushedAlerts:
    return PushedAlerts()


@singleton
def reference_resolver() -> ReferenceResolver:
    seeds = {alert["id"]: alert for alert in seed_alerts()}
    return ReferenceResolver((pushed_alerts().find, detection_service().find, seeds.get), scan_repository())


@singleton
def chat_sessions() -> SessionRepository:
    return SessionRepository()


@singleton
def chat_service() -> ChatService:
    return ChatService(SecurityAdvisor(llm()), reference_resolver())


def knowledge_base() -> "RAGKnowledgeBase":
    from backend.chatbot.knowledge_base import get_knowledge_base

    return get_knowledge_base()


@singleton
def rag_engine() -> "RAGEngine":
    from backend.chatbot.llm_provider import ConfiguredProvider
    from backend.chatbot.rag_engine import RAGEngine

    return RAGEngine(knowledge_base(), ConfiguredProvider(llm()))


async def rag_engine_async() -> "RAGEngine":
    """The first call loads the embedding model, which takes seconds."""
    return await asyncio.to_thread(rag_engine)
