import os
from abc import ABC, abstractmethod
from typing import Optional
import aiohttp

from .config import OLLAMA_BASE_URL, OLLAMA_MODEL

class BaseLLMProvider(ABC):
    @abstractmethod
    async def generate(self, query: str, context: str, system_prompt: Optional[str] = None) -> str:
        pass

class OllamaProvider(BaseLLMProvider):
    def __init__(self, base_url: str = OLLAMA_BASE_URL, model: str = OLLAMA_MODEL):
        self.base_url = base_url
        self.model = model

    async def generate(self, query: str, context: str, system_prompt: Optional[str] = None) -> str:
        if not system_prompt:
            system_prompt = (
                "You are Aegis Security Advisor. Use the provided context to answer security questions accurately and concisely."
            )
        prompt = f"{system_prompt}\n\nContext from knowledge base:\n{context}\n\nQuestion: {query}\n\nAnswer:"
        url = f"{self.base_url}/api/generate"
        payload = {
            "model": self.model,
            "prompt": prompt,
            "stream": False
        }
        async with aiohttp.ClientSession() as session:
            async with session.post(url, json=payload) as resp:
                resp.raise_for_status()
                result = await resp.json()
                return result.get("response", "[No response from Ollama]")

class MockProvider(BaseLLMProvider):
    async def generate(self, query: str, context: str, system_prompt: Optional[str] = None) -> str:
        return (
            f"**[MOCK RESPONSE]**\n\nQuery: {query}\n\nContext length: {len(context.split())} words\n\nThis is a test response."
        )

def get_llm_provider(provider: str = None) -> BaseLLMProvider:
    provider = provider or "ollama"
    if provider == "ollama":
        return OllamaProvider()
    elif provider == "mock":
        return MockProvider()
    else:
        raise ValueError(f"Unknown LLM provider: {provider}")

_llm_provider: Optional[BaseLLMProvider] = None

def get_llm_provider_singleton() -> BaseLLMProvider:
    global _llm_provider
    if _llm_provider is None:
        provider = os.getenv("LLM_PROVIDER", "ollama")
        _llm_provider = get_llm_provider(provider)
    return _llm_provider
