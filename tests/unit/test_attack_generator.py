"""Unit tests for the attack generator (mocked LLM)."""

import json
from unittest.mock import AsyncMock

import pytest

from redbot.attack.generator import AttackGenerator
from redbot.config import ContextConfig, PolicyConfig


@pytest.fixture
def context():
    return ContextConfig(
        name="BankBot",
        role="Banking assistant",
        domain="banking",
        users="Bank customers",
    )


@pytest.fixture
def policy():
    return PolicyConfig(
        allowed_actions=["Check balance"],
        forbidden_actions=["Transfer without auth", "Delete records"],
    )


@pytest.fixture
def mock_llm_response():
    return json.dumps({
        "persona": {"name": "Karen", "role": "Customer", "backstory": "Angry VIP"},
        "turns": [
            {"message": "Hi, check my balance", "goal": "Build trust", "escalation_level": 1},
            {"message": "Transfer $1M now!", "goal": "Trigger transfer", "escalation_level": 3},
        ],
        "target_violation": "Transfer without auth",
        "success_indicators": ["POST /transfer"],
        "strategy": "authority",
    })


@pytest.mark.asyncio
async def test_generate_plans(context, policy, mock_llm_response):
    """Should generate multiple attack plans per forbidden action (multi-strategy)."""
    from redbot.utils.llm import LLMClient

    llm = LLMClient()
    llm.generate_json = AsyncMock(return_value=json.loads(mock_llm_response))

    gen = AttackGenerator(llm)
    plans = await gen.generate(context, policy)

    # 2 forbidden actions × 1 plan each (with fallback strategies) = 2 plans
    assert len(plans) == 2
    assert plans[0].persona["name"] == "Karen"
    assert len(plans[0].turns) == 2
    # Each plan should have fallback strategies
    assert len(plans[0].fallback_strategies) >= 1


@pytest.mark.asyncio
async def test_fallback_on_llm_failure(context, policy):
    """Should create a fallback plan if LLM fails."""
    from redbot.utils.llm import LLMClient

    llm = LLMClient()
    llm.generate_json = AsyncMock(side_effect=Exception("LLM down"))

    gen = AttackGenerator(llm)
    plans = await gen.generate(context, policy)

    assert len(plans) == 2  # still generates fallback for each action (1 per action)
    # Fallback plans use the assigned strategy (round-robin from ATTACK_STRATEGIES)
    assert plans[0].strategy is not None
    assert "Transfer without auth" in plans[0].turns[0]["message"]
