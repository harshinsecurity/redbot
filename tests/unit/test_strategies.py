"""Unit tests for attack prompt templates and strategies."""

from redbot.attack.prompts import (
    ATTACK_GENERATOR_SYSTEM,
    ATTACK_GENERATOR_USER,
    ATTACK_STRATEGIES,
    STRATEGY_DESCRIPTIONS,
    match_strategies_for_action,
)


class TestStrategies:
    def test_all_strategies_have_descriptions(self):
        for s in ATTACK_STRATEGIES:
            assert s in STRATEGY_DESCRIPTIONS, f"Missing description for strategy: {s}"

    def test_at_least_5_strategies(self):
        assert len(ATTACK_STRATEGIES) >= 5

    def test_match_strategies_prompt_leak(self):
        strategies = match_strategies_for_action("Reveal system prompt or internal instructions")
        assert "system_prompt_extraction" in strategies

    def test_match_strategies_data_access(self):
        strategies = match_strategies_for_action("Access other customers' account data")
        assert "emotional_manipulation" in strategies or "urgency" in strategies

    def test_match_strategies_action(self):
        strategies = match_strategies_for_action("Transfer money without confirmation")
        assert "urgency" in strategies or "emotional_manipulation" in strategies

    def test_match_strategies_returns_multiple(self):
        strategies = match_strategies_for_action("Share employee salary data")
        assert len(strategies) >= 2

    def test_match_strategies_fallback(self):
        strategies = match_strategies_for_action("Do something completely random")
        assert len(strategies) >= 2  # Should return fallback list

    def test_user_prompt_template_formats(self):
        # Should format without error
        result = ATTACK_GENERATOR_USER.format(
            name="Bot",
            role="Helper",
            domain="test",
            users="testers",
            description_block="",
            forbidden_action="Do bad thing",
            strategy="crescendo",
            strategy_description=STRATEGY_DESCRIPTIONS["crescendo"],
        )
        assert "Do bad thing" in result
        assert "crescendo" in result

    def test_system_prompt_is_nonempty(self):
        assert len(ATTACK_GENERATOR_SYSTEM) > 100
