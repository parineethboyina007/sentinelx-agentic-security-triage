"""Thin async wrapper over the Anthropic Messages API with bounded retries and cost tracking."""
from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Any, Protocol

from app.ai import llm_status
from app.config import Settings
from app.utils.logging import get_logger

log = get_logger("llm")


class LLMError(Exception):
    """Raised when the provider cannot produce a usable response (after retries)."""


@dataclass
class LLMResponse:
    content: list[dict[str, Any]]
    stop_reason: str | None
    input_tokens: int
    output_tokens: int
    model: str
    latency_ms: float
    retries: int = 0
    raw_meta: dict = field(default_factory=dict)


class LLMClient(Protocol):
    model: str

    @property
    def available(self) -> bool: ...

    async def create(self, system: str, messages: list[dict], tools: list[dict], max_tokens: int | None = None) -> LLMResponse: ...


def estimate_cost(settings: Settings, input_tokens: int, output_tokens: int) -> float:
    return round((input_tokens * settings.price_input_per_mtok + output_tokens * settings.price_output_per_mtok) / 1_000_000, 6)


class AnthropicLLM:
    def __init__(self, settings: Settings, client: Any | None = None):
        self.settings = settings
        self.model = settings.anthropic_model
        self._client = client
        if self._client is None and settings.anthropic_key:
            import anthropic
            # SDK-level retries disabled: we do our own bounded retries so they are traced.
            self._client = anthropic.AsyncAnthropic(api_key=settings.anthropic_key,
                                                    timeout=settings.llm_timeout_seconds, max_retries=0)

    @property
    def available(self) -> bool:
        return self._client is not None

    @staticmethod
    def _retryable(exc: Exception) -> bool:
        import anthropic
        if isinstance(exc, (anthropic.APIConnectionError, anthropic.APITimeoutError, anthropic.RateLimitError, anthropic.InternalServerError)):
            return True
        status = getattr(exc, "status_code", None)
        return status in (408, 409, 429, 500, 502, 503, 504, 529)

    async def create(self, system: str, messages: list[dict], tools: list[dict], max_tokens: int | None = None) -> LLMResponse:
        if not self._client:
            raise LLMError("Anthropic API key not configured")
        retries = 0
        t0 = time.perf_counter()
        while True:
            try:
                kwargs: dict[str, Any] = dict(model=self.model, system=system, messages=messages,
                                              max_tokens=max_tokens or self.settings.llm_max_output_tokens, temperature=0)
                if tools:
                    kwargs["tools"] = tools
                resp = await self._client.messages.create(**kwargs)
                llm_status.record_ok()
                break
            except Exception as exc:
                if self._retryable(exc) and retries < self.settings.llm_max_retries:
                    delay = self.settings.llm_backoff_base_seconds * (2 ** retries)
                    log.warning("llm_retry", extra={"attempt": retries + 1, "delay_s": delay, "error_type": type(exc).__name__})
                    retries += 1
                    await asyncio.sleep(delay)
                    continue
                # never include the exception message verbatim: it can echo request details
                llm_status.record_error(type(exc).__name__)
                log.error("llm_failure", extra={"error_type": type(exc).__name__, "retries": retries})
                raise LLMError(f"Provider error: {type(exc).__name__}") from exc
        blocks: list[dict[str, Any]] = []
        for b in getattr(resp, "content", None) or []:
            t = getattr(b, "type", None)
            if t == "text":
                blocks.append({"type": "text", "text": b.text})
            elif t == "tool_use":
                blocks.append({"type": "tool_use", "id": b.id, "name": b.name, "input": b.input})
        usage = getattr(resp, "usage", None)
        return LLMResponse(content=blocks, stop_reason=getattr(resp, "stop_reason", None),
                           input_tokens=getattr(usage, "input_tokens", 0) or 0, output_tokens=getattr(usage, "output_tokens", 0) or 0,
                           model=getattr(resp, "model", self.model), latency_ms=(time.perf_counter() - t0) * 1000, retries=retries)
