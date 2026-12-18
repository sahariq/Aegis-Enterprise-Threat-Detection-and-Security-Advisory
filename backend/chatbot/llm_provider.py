from abc import ABC, abstractmethod
from typing import Optional

from backend.llm import LLMChain

SYSTEM_PROMPT = (
    "You are Aegis Security Advisor. Use the provided context to answer security questions accurately and concisely."
)


class BaseLLMProvider(ABC):
    @abstractmethod
    async def generate(self, query: str, context: str, system_prompt: Optional[str] = None) -> str: ...


class ConfiguredProvider(BaseLLMProvider):
    def __init__(self, llm: LLMChain):
        self._llm = llm

    async def generate(self, query: str, context: str, system_prompt: Optional[str] = None) -> str:
        answer = await self._llm.complete(
            f"{system_prompt or SYSTEM_PROMPT}\n\nContext from knowledge base:\n{context}"
            f"\n\nQuestion: {query}\n\nAnswer:"
        )
        return answer or f"No AI provider is available, so here are the closest notes:\n\n{context}"


class MockProvider(BaseLLMProvider):
    """Fixed reply for tests."""

    async def generate(self, query: str, context: str, system_prompt: Optional[str] = None) -> str:
        return f"**[MOCK RESPONSE]**\n\nQuery: {query}\n\nContext length: {len(context.split())} words"
