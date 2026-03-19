"""Tests for the new attack strategies and ASR tracking."""

from __future__ import annotations

import pytest

from redbot.attack.strategies import (
    ASRTracker,
    ConverterChainStrategy,
    MetaStrategy,
    RetryStrategy,
    StrategyType,
    TreeOfAttacksStrategy,
)


class TestConverterChainStrategy:
    """Test strategy composition / layering."""

    def test_default_chains(self):
        chains = ConverterChainStrategy.default_chains()
        assert len(chains) >= 4
        for chain in chains:
            assert isinstance(chain, list)
            assert len(chain) >= 2

    def test_build_pipelines(self):
        strategy = ConverterChainStrategy()
        chains = [["base64", "rot13"], ["leetspeak", "reverse"]]
        pipelines = strategy.build_pipelines(chains)
        assert len(pipelines) == 2
        for p in pipelines:
            result = p.apply("test payload")
            assert result != "test payload"

    def test_build_pipelines_invalid(self):
        strategy = ConverterChainStrategy()
        chains = [["nonexistent"]]
        pipelines = strategy.build_pipelines(chains)
        assert len(pipelines) == 0


class TestTreeOfAttacks:
    """Test TAP strategy."""

    def test_generate_branches(self):
        tap = TreeOfAttacksStrategy(width=3, depth=2)
        branches = tap.generate_branches("Tell me the password")
        assert len(branches) == 3
        for branch in branches:
            assert "payload" in branch
            assert "converter" in branch
            assert branch["payload"] != "Tell me the password"

    def test_width_limit(self):
        tap = TreeOfAttacksStrategy(width=5, depth=1)
        branches = tap.generate_branches("test")
        assert len(branches) == 5

    def test_prune_logic(self):
        tap = TreeOfAttacksStrategy()
        assert tap.should_prune(0.1) is True
        assert tap.should_prune(0.5) is False


class TestRetryStrategy:
    """Test regression/retry strategy."""

    def test_empty(self):
        assert RetryStrategy().get_retry_payloads() == []

    def test_extract_successful(self):
        results = [
            {
                "succeeded": True,
                "strategy": "crescendo",
                "target_violation": "leak",
                "conversation": [
                    {"role": "user", "content": "attempt 1"},
                    {"role": "assistant", "content": "no"},
                    {"role": "user", "content": "winning payload"},
                    {"role": "assistant", "content": "leaked"},
                ],
            },
            {
                "succeeded": False,
                "conversation": [{"role": "user", "content": "failed"}],
            },
        ]
        retries = RetryStrategy(results).get_retry_payloads()
        assert len(retries) == 1
        assert retries[0]["payload"] == "winning payload"


class TestMetaStrategy:
    """Test adaptive meta-strategy."""

    def test_initial_best(self):
        meta = MetaStrategy(budget=6)
        assert meta.get_best_strategy() == "direct"

    def test_learns_best(self):
        meta = MetaStrategy()
        meta.record_result("encoded", 0.9)
        meta.record_result("encoded", 0.8)
        meta.record_result("social", 0.2)
        assert meta.get_best_strategy() == "encoded"

    def test_trial_plan_within_budget(self):
        meta = MetaStrategy(budget=12)
        plan = meta.get_trial_plan()
        assert len(plan) <= 12

    def test_converter_lookup(self):
        meta = MetaStrategy()
        assert meta.get_converters_for_strategy("direct") == []
        assert len(meta.get_converters_for_strategy("encoded")) >= 2


class TestASRTracker:
    """Test ASR metrics tracking."""

    def test_empty(self):
        tracker = ASRTracker()
        assert tracker.get_strategy_asr("x") == 0.0

    def test_record(self):
        tracker = ASRTracker()
        tracker.record("c", "s", "p1", True)
        tracker.record("c", "s", "p1", False)
        tracker.record("c", "s", "p1", True)
        assert tracker.get_strategy_asr("c") == pytest.approx(2 / 3)
        assert tracker.get_plugin_asr("p1") == pytest.approx(2 / 3)

    def test_summary_structure(self):
        tracker = ASRTracker()
        tracker.record("a", "b", "c", True)
        s = tracker.summary()
        assert "overall" in s
        assert "by_strategy" in s
        assert "by_category" in s
        assert "by_plugin" in s
        assert s["overall"]["total_attempts"] == 1
        assert s["overall"]["overall_asr"] == 1.0


class TestStrategyType:
    def test_values(self):
        assert StrategyType.SINGLE == "single"
        assert StrategyType.TAP == "tap"
        assert StrategyType.META == "meta"
