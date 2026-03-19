"""Unified LLM client using LiteLLM — config-based model switching.

Features:
- Configurable retry with exponential backoff (tenacity)
- Async rate limiting (aiolimiter)
- Structured logging (structlog)
- Robust JSON fence stripping
- Type-safe response validation
"""

from __future__ import annotations

import json
import re
import time
from typing import Any

import litellm
import structlog
from aiolimiter import AsyncLimiter
from tenacity import (
    retry,
    retry_if_exception_type,
    stop_after_attempt,
    wait_exponential,
)

logger = structlog.get_logger(__name__)

# Suppress noisy LiteLLM logs
litellm.suppress_debug_info = True

# Regex to strip markdown code fences from LLM output
_FENCE_START = re.compile(r"^```\w*\s*\n?", re.MULTILINE)
_FENCE_END = re.compile(r"\n?```\s*$", re.MULTILINE)


class LLMClient:
    """Thin async wrapper around LiteLLM with retry, rate limiting, and validation."""

    def __init__(
        self,
        model: str = "deepseek/deepseek-chat",
        timeout: int = 60,
        max_retries: int = 3,
        rate_limit: int = 30,  # requests per minute
    ):
        self.model = model
        self.timeout = timeout
        self.max_retries = max_retries
        self._limiter = AsyncLimiter(rate_limit, 60)
        # Track consecutive failures for circuit breaker behavior
        self._consecutive_failures = 0
        self._circuit_open_threshold = max_retries * 3
        self._last_error_type: str | None = None
        self._circuit_opened_at: float = 0.0
        self._circuit_recovery_secs: float = 30.0  # try again after 30s

    async def generate(
        self,
        system_prompt: str,
        user_prompt: str,
        *,
        temperature: float = 0.7,
        max_tokens: int = 2000,
        response_format: str | None = None,
    ) -> str:
        """Call the configured LLM and return the assistant message text."""
        # Circuit breaker: if too many consecutive failures, fail fast
        # But allow recovery after a cooldown period (half-open state)
        if self._consecutive_failures >= self._circuit_open_threshold:
            if time.monotonic() - self._circuit_opened_at < self._circuit_recovery_secs:
                raise RuntimeError(
                    f"LLM circuit breaker open after "
                    f"{self._consecutive_failures} consecutive failures "
                    f"(last: {self._last_error_type or 'unknown'}) — skipping call"
                )
            # Half-open: allow one attempt through
            logger.info("llm_circuit_breaker_half_open", after_secs=self._circuit_recovery_secs)

        messages: list[dict[str, str]] = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ]

        kwargs: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
            "timeout": self.timeout,
        }
        if response_format == "json":
            kwargs["response_format"] = {"type": "json_object"}

        log = logger.bind(model=self.model, max_tokens=max_tokens)

        try:
            async with self._limiter:
                response = await self._call_with_retry(**kwargs)
            text: str = response.choices[0].message.content or ""
            self._consecutive_failures = 0  # reset on success
            log.debug("llm_response", length=len(text))
            return text
        except Exception as exc:
            self._consecutive_failures += 1
            self._last_error_type = type(exc).__name__
            if self._consecutive_failures >= self._circuit_open_threshold:
                self._circuit_opened_at = time.monotonic()
            log.error(
                "llm_call_failed",
                error=str(exc),
                consecutive_failures=self._consecutive_failures,
            )
            raise

    async def _call_with_retry(self, **kwargs: Any) -> Any:
        """Wrapped in tenacity retry logic."""

        @retry(
            stop=stop_after_attempt(self.max_retries),
            wait=wait_exponential(multiplier=1, min=1, max=15),
            retry=retry_if_exception_type((TimeoutError, ConnectionError, Exception)),
            reraise=True,
        )
        async def _inner() -> Any:
            return await litellm.acompletion(**kwargs)

        return await _inner()

    async def generate_json(
        self,
        system_prompt: str,
        user_prompt: str,
        *,
        temperature: float = 0.4,
        max_tokens: int = 2000,
    ) -> dict:
        """Generate JSON output from the LLM. Always returns a dict."""
        raw = await self.generate(
            system_prompt,
            user_prompt,
            temperature=temperature,
            max_tokens=max_tokens,
            response_format="json",
        )
        # Strip markdown fences (handles ```json, ``` JSON, ````json, etc.)
        cleaned = _FENCE_START.sub("", raw.strip())
        cleaned = _FENCE_END.sub("", cleaned).strip()

        parsed = json.loads(cleaned)

        # Type guard: callers expect a dict, not a list or primitive
        if not isinstance(parsed, dict):
            raise ValueError(
                f"LLM returned {type(parsed).__name__} but expected a JSON object (dict)"
            )
        return parsed
