import os
from abc import ABC, abstractmethod
from typing import Any, Optional

import aiohttp

MAX_TOKENS = 2048


class LLMProvider(ABC):
    name: str
    timeout_seconds = 30

    @abstractmethod
    def is_configured(self) -> bool: ...

    @abstractmethod
    async def complete(self, prompt: str) -> str: ...

    async def _post(self, url: str, body: dict[str, Any], headers: Optional[dict[str, str]] = None) -> dict[str, Any]:
        timeout = aiohttp.ClientTimeout(total=self.timeout_seconds)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.post(url, json=body, headers=headers) as response:
                response.raise_for_status()
                return await response.json()


class GeminiProvider(LLMProvider):
    name = "gemini"
    BASE_URL = "https://generativelanguage.googleapis.com/v1beta/models"

    def __init__(self) -> None:
        self._key = os.getenv("GEMINI_API_KEY", "")
        self._model = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite").removeprefix("models/")

    def is_configured(self) -> bool:
        return bool(self._key)

    async def complete(self, prompt: str) -> str:
        body = {
            "contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {"maxOutputTokens": MAX_TOKENS, "temperature": 0.3},
        }
        data = await self._post(f"{self.BASE_URL}/{self._model}:generateContent", body, {"x-goog-api-key": self._key})
        return data["candidates"][0]["content"]["parts"][0]["text"].strip()


class OpenAICompatibleProvider(LLMProvider):
    def __init__(self, name: str, url: str, key_variable: str, model: str, timeout_seconds: int = 30):
        self.name = name
        self.timeout_seconds = timeout_seconds
        self._url = url
        self._key = os.getenv(key_variable, "")
        self._model = model

    def is_configured(self) -> bool:
        return bool(self._key)

    async def complete(self, prompt: str) -> str:
        body = {"model": self._model, "messages": [{"role": "user", "content": prompt}], "max_tokens": MAX_TOKENS}
        data = await self._post(self._url, body, {"Authorization": f"Bearer {self._key}"})
        return data["choices"][0]["message"]["content"].strip()


class OllamaProvider(LLMProvider):
    name = "ollama"
    timeout_seconds = 60

    def __init__(self) -> None:
        self._base_url = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
        self._model = os.getenv("OLLAMA_MODEL", "llama3")

    def is_configured(self) -> bool:
        return True

    async def complete(self, prompt: str) -> str:
        body = {"model": self._model, "prompt": prompt, "stream": False}
        data = await self._post(f"{self._base_url}/api/generate", body)
        return data.get("response", "").strip()


def _openai() -> LLMProvider:
    return OpenAICompatibleProvider(
        "openai",
        "https://api.openai.com/v1/chat/completions",
        "OPENAI_API_KEY",
        os.getenv("OPENAI_MODEL", "gpt-3.5-turbo"),
    )


def _groq() -> LLMProvider:
    return OpenAICompatibleProvider(
        "groq",
        "https://api.groq.com/openai/v1/chat/completions",
        "GROQ_API_KEY",
        os.getenv("GROQ_MODEL", "llama3-8b-8192"),
        timeout_seconds=20,
    )


_FACTORIES = {"gemini": GeminiProvider, "groq": _groq, "openai": _openai, "ollama": OllamaProvider}
_DEFAULT_ORDER = ("gemini", "groq", "openai", "ollama")
_FALLBACK_ORDER = {
    "groq": ("groq", "gemini", "openai", "ollama"),
    "openai": ("openai", "gemini", "groq", "ollama"),
    "ollama": ("ollama", "gemini", "groq"),
}


def configured_providers() -> list[LLMProvider]:
    preferred = os.getenv("LLM_PROVIDER", "ollama").lower()
    providers = (_FACTORIES[name]() for name in _FALLBACK_ORDER.get(preferred, _DEFAULT_ORDER))
    return [provider for provider in providers if provider.is_configured()]
