from abc import ABC, abstractmethod
from typing import Optional

SYSTEM_PROMPT = (
    "You are Aegis Security Advisor. Use the provided context to answer security questions "
    "accurately and concisely."
)


class BaseLLMProvider(ABC):
    @abstractmethod
    async def generate(self, query: str, context: str, system_prompt: Optional[str] = None) -> str:
        pass


class ConfiguredProvider(BaseLLMProvider):
    """Uses the provider set in .env, with the same fallbacks as the advisor."""

    async def generate(self, query: str, context: str, system_prompt: Optional[str] = None) -> str:
        from .advisor import call_llm  # advisor imports this module

        answer = await call_llm(
            f"{system_prompt or SYSTEM_PROMPT}\n\nContext from knowledge base:\n{context}"
            f"\n\nQuestion: {query}\n\nAnswer:"
        )
        return answer or f"No AI provider is available, so here are the closest notes:\n\n{context}"


class MockProvider(BaseLLMProvider):
    """Fixed reply for tests."""

    async def generate(self, query: str, context: str, system_prompt: Optional[str] = None) -> str:
        return f"**[MOCK RESPONSE]**\n\nQuery: {query}\n\nContext length: {len(context.split())} words"
