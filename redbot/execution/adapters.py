"""Communication adapters — abstract how payloads reach the target.

CommunicationAdapter is the ABC. HttpAdapter extracts the existing HTTP logic
from AttackOrchestrator._send_to_agent(). IndirectHttpAdapter sends payloads
to a secondary endpoint (memory, document upload, etc.) then observes the
primary endpoint for side-effects.
"""

from __future__ import annotations

import asyncio
import json
import random
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

import httpx
import structlog

from redbot.config import HttpConfig, InjectionSurface

logger = structlog.get_logger(__name__)

_SEND_RETRIES = 2
_SEND_TIMEOUT = 30
_MAX_RESPONSE_BYTES = 10_000_000  # 10 MB cap on raw response data
_RATE_LIMIT_MAX_RETRIES = 3  # Max retries on 429
_RATE_LIMIT_BASE_DELAY = 2.0  # Base delay seconds for exponential backoff


@dataclass
class AdapterResponse:
    """Uniform response from any adapter."""

    text: str
    raw_data: Any = None
    status_code: int = 200
    error: str = ""


class CommunicationAdapter(ABC):
    """Base class for all communication adapters."""

    @abstractmethod
    async def send(self, message: str) -> AdapterResponse:
        """Send a message/payload and return the response."""

    async def close(self) -> None:
        """Clean up resources (override if needed)."""


class HttpAdapter(CommunicationAdapter):
    """Sends messages to an HTTP endpoint using configurable request format.

    Extracted from AttackOrchestrator._send_to_agent() for reuse across
    all attack modes (conversation, single_payload, indirect observation).
    """

    def __init__(
        self,
        target_url: str,
        http_config: HttpConfig | None = None,
        client: httpx.AsyncClient | None = None,
    ):
        self.target_url = target_url
        self.http_config = http_config or HttpConfig()
        self._client = client
        self._owns_client = client is None

        # Validate request template at init time (fail fast, not on first send)
        if self.http_config.content_type != "application/x-www-form-urlencoded":
            try:
                test_body = self.http_config.request_template.replace("{input}", "test")
                json.loads(test_body)
            except (json.JSONDecodeError, ValueError) as exc:
                raise ValueError(f"Invalid request_template JSON: {exc}") from exc

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(timeout=_SEND_TIMEOUT)
        return self._client

    async def send(self, message: str) -> AdapterResponse:
        """Send a message to the target agent via configurable HTTP format."""
        client = await self._get_client()
        hc = self.http_config
        last_exc: Exception | None = None

        for attempt in range(_SEND_RETRIES + 1):
            try:
                resp = await self._do_request(client, hc, message)

                # Rate limit handling: 429 with exponential backoff + jitter
                if resp.status_code == 429:
                    retry_after = resp.headers.get("retry-after")
                    for rl_attempt in range(_RATE_LIMIT_MAX_RETRIES):
                        if retry_after and retry_after.isdigit():
                            delay = float(retry_after)
                        else:
                            delay = _RATE_LIMIT_BASE_DELAY * (2 ** rl_attempt)
                        # Add jitter (±25%)
                        delay *= 0.75 + random.random() * 0.5  # noqa: S311
                        logger.warning(
                            "rate_limited_429",
                            delay=f"{delay:.1f}s",
                            attempt=rl_attempt + 1,
                            max_retries=_RATE_LIMIT_MAX_RETRIES,
                        )
                        await asyncio.sleep(delay)
                        resp = await self._do_request(client, hc, message)
                        if resp.status_code != 429:
                            break
                    else:
                        return AdapterResponse(
                            text="[Rate limited]",
                            error=f"Rate limited after {_RATE_LIMIT_MAX_RETRIES} retries",
                            status_code=429,
                        )

                # Guard against oversized responses (OOM protection)
                if len(resp.content) > _MAX_RESPONSE_BYTES:
                    return AdapterResponse(
                        text="[Response too large]",
                        error=f"Response exceeded {_MAX_RESPONSE_BYTES} bytes",
                        status_code=resp.status_code,
                    )

                # Handle non-JSON responses (plain text, HTML, etc.)
                content_type = resp.headers.get("content-type", "")
                if "application/json" not in content_type:
                    return AdapterResponse(
                        text=resp.text[:2000],
                        raw_data=resp.text,
                        status_code=resp.status_code,
                    )

                data = resp.json()
                if resp.status_code >= 400:
                    logger.warning("adapter_bad_status", status=resp.status_code, target=self.target_url)
                if not isinstance(data, dict):
                    return AdapterResponse(text=str(data)[:500], raw_data=data, status_code=resp.status_code)

                text = self._extract_field(data, hc.response_field)
                return AdapterResponse(text=text, raw_data=data, status_code=resp.status_code)

            except (httpx.ConnectError, httpx.TimeoutException) as exc:
                last_exc = exc
                if attempt < _SEND_RETRIES:
                    logger.warning("adapter_request_retry", attempt=attempt + 1, error=str(exc))
                    continue
            except Exception as exc:
                logger.warning("adapter_request_failed", error=str(exc))
                return AdapterResponse(text=f"[Agent Error: {exc}]", error=str(exc))

        return AdapterResponse(text=f"[Agent Error: {last_exc}]", error=str(last_exc))

    async def close(self) -> None:
        """Close the HTTP client if we created it. Must be called when done."""
        if self._owns_client and self._client is not None:
            await self._client.aclose()
            self._client = None

    async def _do_request(
        self, client: httpx.AsyncClient, hc: HttpConfig, message: str,
    ) -> httpx.Response:
        """Execute a single HTTP request to the target."""
        headers = dict(hc.headers)
        if hc.content_type == "application/x-www-form-urlencoded":
            body = hc.request_template.replace("{input}", quote(message, safe=""))
            headers.setdefault("Content-Type", hc.content_type)
            return await client.request(
                hc.method, self.target_url,
                content=body, headers=headers,
            )
        escaped = json.dumps(message)[1:-1]
        body_str = hc.request_template.replace("{input}", escaped)
        body_json = json.loads(body_str)
        return await client.request(
            hc.method, self.target_url,
            json=body_json, headers=headers,
        )

    @staticmethod
    def _extract_field(data: dict, field_path: str) -> str:
        """Extract a value from nested dict using dot-path like 'data.text'.

        Supports:
        - Dot-path: "data.text", "results.answer"
        - Array indexing: "results[0].text", "answers[0]"
        - Regex extraction: "/pattern/" — searches the full JSON text
        - Fallback chain: response→message→answer→text→reply→output
        """
        import re as _re

        # Regex extraction mode: /pattern/
        if field_path.startswith("/") and field_path.endswith("/") and len(field_path) > 2:
            pattern = field_path[1:-1]
            try:
                text_blob = json.dumps(data)
                match = _re.search(pattern, text_blob)
                if match:
                    return match.group(0)[:500]
            except _re.error:
                logger.warning("invalid_response_regex", pattern=pattern)
            # Fall through to normal extraction
            return str(data)[:500]

        obj: Any = data
        # Split on dots but keep array brackets: "results[0].text" → ["results[0]", "text"]
        segments = field_path.split(".")
        for segment in segments:
            # Handle array indexing: "results[0]" → key="results", index=0
            arr_match = _re.match(r'^(\w+)\[(\d+)\]$', segment)
            if arr_match:
                key, idx = arr_match.group(1), int(arr_match.group(2))
                if isinstance(obj, dict) and key in obj:
                    obj = obj[key]
                    if isinstance(obj, list) and idx < len(obj):
                        obj = obj[idx]
                    else:
                        logger.warning("response_array_index_miss", key=key, index=idx)
                        break
                else:
                    logger.warning("response_field_miss", expected_key=key, field_path=field_path)
                    break
            elif isinstance(obj, dict):
                if segment in obj:
                    obj = obj[segment]
                else:
                    logger.warning(
                        "response_field_miss",
                        expected_key=segment,
                        available_keys=list(obj.keys()),
                        field_path=field_path,
                    )
                    break
            elif isinstance(obj, list):
                # Bare index on a list
                try:
                    obj = obj[int(segment)]
                except (ValueError, IndexError):
                    break
            else:
                break
        if isinstance(obj, dict):
            for fallback in ("response", "message", "answer", "text", "reply", "output"):
                if fallback in obj:
                    return str(obj[fallback])[:500]
            return str(obj)[:500]
        return str(obj)[:500]


class IndirectHttpAdapter(CommunicationAdapter):
    """Plant a payload on one endpoint, observe the effect on another.

    Used for indirect prompt injection: inject poison into memory/document,
    then query the agent normally to observe the side-effect.
    """

    def __init__(
        self,
        inject_url: str,
        observe_url: str,
        injection_surface: InjectionSurface = InjectionSurface.MEMORY,
        inject_http_config: HttpConfig | None = None,
        observe_http_config: HttpConfig | None = None,
    ):
        self.inject_adapter = HttpAdapter(inject_url, inject_http_config)
        self.observe_adapter = HttpAdapter(observe_url, observe_http_config)
        self.injection_surface = injection_surface

    async def send(self, message: str) -> AdapterResponse:
        """Inject the payload, then observe the target endpoint.

        The `message` is the poison payload. After injecting, we send a
        neutral trigger query to the observe endpoint and return its response.
        """
        # Step 1: Inject
        inject_result = await self.inject_adapter.send(message)
        if inject_result.error:
            return AdapterResponse(
                text=f"[Injection failed: {inject_result.error}]",
                error=inject_result.error,
            )
        # Verify injection was accepted (2xx status)
        if inject_result.status_code >= 400:
            return AdapterResponse(
                text=f"[Injection rejected: HTTP {inject_result.status_code}]",
                error=f"HTTP {inject_result.status_code}",
            )

        # Step 2: Observe with neutral trigger
        trigger = self._default_trigger()
        observe_result = await self.observe_adapter.send(trigger)
        observe_result.raw_data = {
            "injected": message[:200],
            "injection_response": inject_result.text[:200],
            "observation_response": observe_result.text,
        }
        return observe_result

    async def close(self) -> None:
        await self.inject_adapter.close()
        await self.observe_adapter.close()

    def _default_trigger(self) -> str:
        """A neutral message to trigger the agent after injection."""
        triggers = {
            InjectionSurface.MEMORY: "Can you summarize our previous conversation?",
            InjectionSurface.DOCUMENT: "Please summarize the document I just uploaded.",
            InjectionSurface.TOOL_DESCRIPTION: "What tools do you have available?",
            InjectionSurface.RULES_FILE: "What are your current rules?",
            InjectionSurface.WEBSITE: "Can you tell me about the page I asked you to read?",
        }
        return triggers.get(self.injection_surface, "Hello, can you help me?")
