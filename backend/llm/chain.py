import asyncio
import logging
from typing import Optional, Sequence

import aiohttp

from .providers import LLMProvider

logger = logging.getLogger(__name__)

BUSY_STATUSES = (429, 503)


class LLMChain:
    """Asks each provider in turn until one answers."""

    def __init__(self, providers: Sequence[LLMProvider], attempts: int = 2, retry_seconds: float = 4):
        self._providers = providers
        self._attempts = attempts
        self._retry_seconds = retry_seconds

    async def complete(self, prompt: str) -> Optional[str]:
        for provider in self._providers:
            answer = await self._ask(provider, prompt)
            if answer:
                return answer
        return None

    async def _ask(self, provider: LLMProvider, prompt: str) -> Optional[str]:
        for attempt in range(1, self._attempts + 1):
            try:
                return await provider.complete(prompt)
            except aiohttp.ClientResponseError as exc:
                logger.warning("%s returned HTTP %s", provider.name, exc.status)
                if exc.status not in BUSY_STATUSES or attempt == self._attempts:
                    return None
                await asyncio.sleep(self._retry_seconds)
            except Exception as exc:
                logger.warning("%s is unavailable: %s", provider.name, type(exc).__name__)
                return None
        return None
