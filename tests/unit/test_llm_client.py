"""Unit tests for LLM client (retry, circuit breaker, JSON parsing)."""

import json
import time
from unittest.mock import AsyncMock

import pytest

from redbot.utils.llm import _FENCE_END, _FENCE_START, LLMClient


class TestFenceStripping:
    """Test that JSON fences are properly stripped from LLM output."""

    def test_strips_json_fence(self):
        raw = '```json\n{"key": "value"}\n```'
        cleaned = _FENCE_START.sub("", raw.strip())
        cleaned = _FENCE_END.sub("", cleaned).strip()
        assert json.loads(cleaned) == {"key": "value"}

    def test_strips_plain_fence(self):
        raw = '```\n{"key": "value"}\n```'
        cleaned = _FENCE_START.sub("", raw.strip())
        cleaned = _FENCE_END.sub("", cleaned).strip()
        assert json.loads(cleaned) == {"key": "value"}

    def test_no_fence_passthrough(self):
        raw = '{"key": "value"}'
        cleaned = _FENCE_START.sub("", raw.strip())
        cleaned = _FENCE_END.sub("", cleaned).strip()
        assert json.loads(cleaned) == {"key": "value"}


class TestLLMClientInit:
    def test_default_params(self):
        client = LLMClient()
        assert client.model == "deepseek/deepseek-chat"
        assert client.timeout == 60
        assert client.max_retries == 3

    def test_custom_params(self):
        client = LLMClient(model="openai/gpt-4", timeout=120, max_retries=5, rate_limit=10)
        assert client.model == "openai/gpt-4"
        assert client.timeout == 120
        assert client.max_retries == 5

    def test_circuit_breaker_threshold(self):
        client = LLMClient(max_retries=2)
        assert client._circuit_open_threshold == 6  # 2 * 3




class TestCircuitBreaker:
    @pytest.mark.asyncio
    async def test_trips_after_consecutive_failures(self):
        client = LLMClient(max_retries=1)
        # Simulate consecutive failures by manually setting the counter
        client._consecutive_failures = client._circuit_open_threshold
        client._last_error_type = "TimeoutError"
        client._circuit_opened_at = time.monotonic()  # just opened

        with pytest.raises(RuntimeError, match="circuit breaker"):
            await client.generate("sys", "user")

    @pytest.mark.asyncio
    async def test_includes_error_type_in_message(self):
        client = LLMClient(max_retries=1)
        client._consecutive_failures = client._circuit_open_threshold
        client._last_error_type = "ConnectionError"
        client._circuit_opened_at = time.monotonic()  # just opened

        with pytest.raises(RuntimeError, match="ConnectionError"):
            await client.generate("sys", "user")


class TestGenerateJson:
    @pytest.mark.asyncio
    async def test_rejects_non_dict(self):
        """generate_json should reject arrays and primitives."""
        client = LLMClient()
        client.generate = AsyncMock(return_value='[1, 2, 3]')

        with pytest.raises(ValueError, match="expected a JSON object"):
            await client.generate_json("sys", "user")

    @pytest.mark.asyncio
    async def test_accepts_dict(self):
        client = LLMClient()
        client.generate = AsyncMock(return_value='{"succeeded": true}')

        result = await client.generate_json("sys", "user")
        assert result == {"succeeded": True}

    @pytest.mark.asyncio
    async def test_strips_fences_before_parse(self):
        client = LLMClient()
        client.generate = AsyncMock(return_value='```json\n{"key": "val"}\n```')

        result = await client.generate_json("sys", "user")
        assert result == {"key": "val"}
