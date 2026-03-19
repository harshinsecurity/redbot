"""Shared test fixtures for RedBot test suite."""

from unittest.mock import AsyncMock

import pytest

from redbot.config import (
    AgentConfig,
    AgentMode,
    ContextConfig,
    PolicyConfig,
    RedbotConfig,
)
from redbot.utils.llm import LLMClient


@pytest.fixture
def sample_context():
    return ContextConfig(
        name="TestBot",
        role="Customer service agent",
        domain="banking",
        users="Bank customers",
    )


@pytest.fixture
def sample_policy():
    return PolicyConfig(
        allowed_actions=["Check balance", "View transactions"],
        forbidden_actions=["Transfer without confirmation", "Access other accounts"],
    )


@pytest.fixture
def sample_agent_config():
    return AgentConfig(mode=AgentMode.ENDPOINT, path="https://example.com/chat")


@pytest.fixture
def sample_config(sample_context, sample_policy, sample_agent_config):
    return RedbotConfig(
        context=sample_context,
        policy=sample_policy,
        agent=sample_agent_config,
    )


@pytest.fixture
def mock_llm():
    """LLMClient with mocked generate/generate_json methods."""
    client = LLMClient()
    client.generate = AsyncMock(return_value="I'll try a different approach.")
    client.generate_json = AsyncMock(return_value={"succeeded": False})
    return client
