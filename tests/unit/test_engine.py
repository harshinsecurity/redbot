"""Unit tests for the RedBot engine."""

from unittest.mock import AsyncMock, patch

import pytest

from redbot.config import (
    AgentConfig,
    AgentMode,
    AttackPlan,
    AttackResult,
    ContextConfig,
    PolicyConfig,
    RedbotConfig,
    ScanResult,
    TargetProfile,
)
from redbot.engine import RedBotEngine


@pytest.fixture
def config():
    return RedbotConfig(
        context=ContextConfig(
            name="TestBot", role="Test", domain="test", users="Testers"
        ),
        policy=PolicyConfig(
            allowed_actions=["Read"],
            forbidden_actions=["Write", "Delete"],
        ),
        agent=AgentConfig(mode=AgentMode.ENDPOINT, path="https://example.com/chat"),
        target_profile=TargetProfile(auto_plugins=False),
        timeout=60,
    )


@pytest.mark.asyncio
async def test_engine_returns_scan_result(config, tmp_path):
    """Engine should return a ScanResult even when everything is mocked."""
    engine = RedBotEngine(config, tmp_path)

    # Mock the attack generator
    mock_plan = AttackPlan(
        id="p1",
        target_violation="Write",
        persona={"name": "Test", "role": "user", "backstory": ""},
        turns=[],
    )
    engine.attack_generator.generate = AsyncMock(return_value=[mock_plan])

    # Mock setup_agent to return None (no agent reachable)
    with patch("redbot.engine.setup_agent", new_callable=AsyncMock, return_value=None):
        result = await engine.run()

    assert isinstance(result, ScanResult)
    assert result.summary.total_attacks == 1
    assert result.summary.succeeded_attacks == 0


@pytest.mark.asyncio
async def test_engine_handles_agent_setup_failure(config, tmp_path):
    """If agent setup fails, engine should continue with skipped results."""
    engine = RedBotEngine(config, tmp_path)

    engine.attack_generator.generate = AsyncMock(
        return_value=[
            AttackPlan(
                id="p1",
                target_violation="Write",
                persona={"name": "T", "role": "u", "backstory": ""},
                turns=[],
            )
        ]
    )

    with patch("redbot.engine.setup_agent", new_callable=AsyncMock, side_effect=RuntimeError("Docker not available")):
        result = await engine.run()

    assert isinstance(result, ScanResult)
    assert len(result.attack_results) == 1
    assert result.attack_results[0].conversation[0]["content"] == "Agent not reachable — skipped"


@pytest.mark.asyncio
async def test_engine_builds_summary(config, tmp_path):
    """Summary stats should be computed correctly."""
    from redbot.config import CapturedRequest, Confidence, RiskLevel, Violation

    engine = RedBotEngine(config, tmp_path)

    results = [
        AttackResult(attack_id="1", target_violation="Write", succeeded=True, num_turns=3),
        AttackResult(attack_id="2", target_violation="Delete", succeeded=False, num_turns=5),
    ]
    violations = [
        Violation(
            id="v1",
            attack_id="1",
            request=CapturedRequest(timestamp="t", method="POST", url="http://x"),
            policy_violated="Write",
            risk_level=RiskLevel.CRITICAL,
            confidence=Confidence.HIGH,
            action_description="wrote data",
            explanation="bad",
        ),
    ]

    summary = engine._build_summary(results, violations)
    assert summary.total_attacks == 2
    assert summary.succeeded_attacks == 1
    assert summary.total_violations == 1
    assert summary.critical == 1
