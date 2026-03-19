"""Unit tests for the agent runner module."""

import json

import pytest

from redbot.config import AgentConfig, AgentMode, RiskLevel
from redbot.execution.agent_runner import AgentHandle


class TestAgentHandle:
    def test_endpoint_mode_no_traffic(self):
        handle = AgentHandle(mode=AgentMode.ENDPOINT, agent_url="https://example.com/chat")
        assert handle.agent_url == "https://example.com/chat"

    @pytest.mark.asyncio
    async def test_sdk_mode_reads_traffic(self, tmp_path):
        traffic_data = [
            {
                "timestamp": "2026-01-01T00:00:00Z",
                "method": "POST",
                "url": "http://api/action",
                "headers": {"Authorization": "Bearer secret", "Host": "api"},
                "body": '{"action": "do"}',
                "risk_level": "HIGH",
            }
        ]
        traffic_file = tmp_path / "traffic.json"
        traffic_file.write_text(json.dumps(traffic_data))

        handle = AgentHandle(
            mode=AgentMode.SDK,
            traffic_file=traffic_file,
        )
        captured = await handle.get_captured_traffic()

        assert len(captured) == 1
        assert captured[0].method == "POST"
        assert captured[0].risk_level == RiskLevel.HIGH
        # Headers should be redacted
        assert captured[0].headers["Authorization"] == "***REDACTED***"
        assert captured[0].headers["Host"] == "api"

    @pytest.mark.asyncio
    async def test_sdk_mode_missing_file(self, tmp_path):
        handle = AgentHandle(
            mode=AgentMode.SDK,
            traffic_file=tmp_path / "nonexistent.json",
        )
        captured = await handle.get_captured_traffic()
        assert captured == []

    @pytest.mark.asyncio
    async def test_endpoint_mode_empty_traffic(self):
        handle = AgentHandle(mode=AgentMode.ENDPOINT, agent_url="https://example.com")
        captured = await handle.get_captured_traffic()
        assert captured == []


class TestSetupAgent:
    @pytest.mark.asyncio
    async def test_endpoint_mode_setup(self, tmp_path):
        from redbot.execution.agent_runner import setup_agent

        config = AgentConfig(mode=AgentMode.ENDPOINT, path="https://example.com/chat")
        handle = await setup_agent(config, tmp_path)
        assert handle.agent_url == "https://example.com/chat"
        assert handle.mode == AgentMode.ENDPOINT

    @pytest.mark.asyncio
    async def test_sdk_mode_setup(self, tmp_path):
        from redbot.execution.agent_runner import setup_agent

        config = AgentConfig(mode=AgentMode.SDK, path="mymodule.agent")
        handle = await setup_agent(config, tmp_path)
        assert handle.mode == AgentMode.SDK
        assert handle.traffic_file is not None
