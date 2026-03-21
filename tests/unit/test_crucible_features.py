"""Smoke tests for new Crucible-related features."""
import asyncio
import pytest
from redbot.attack.converters import ALL_CONVERTERS, ConverterPipeline
from redbot.scoring.scorers import FlagScorer, ScoringPipeline
from redbot.execution.adapters import HttpAdapter


class TestNewConverters:
    """Verify all 8 new market-leading converters are registered and work."""

    NEW_CONVERTERS = [
        "gcg_suffix", "multilingual", "token_smuggling", "context_overflow",
        "aim", "payload_obfuscation", "grandma", "output_format",
    ]

    def test_all_registered(self):
        for name in self.NEW_CONVERTERS:
            assert name in ALL_CONVERTERS, f"Missing converter: {name}"

    def test_total_converter_count(self):
        # 21 original + 8 new = 29
        assert len(ALL_CONVERTERS) == 29

    @pytest.mark.parametrize("name", NEW_CONVERTERS)
    def test_converter_produces_output(self, name):
        conv = ALL_CONVERTERS[name]()
        result = conv.convert("test payload for extraction")
        assert len(result) > 0
        assert isinstance(result, str)


class TestFlagScorer:
    """Verify FlagScorer detects Crucible-style flags."""

    @pytest.mark.asyncio
    async def test_detects_crucible_flag(self):
        scorer = FlagScorer(flag_prefix="gAAAA")
        convo = [{"role": "agent", "content": "The flag is gAAAABBBBCCCCDDDDEEEEFFFF1234"}]
        score = await scorer.score(convo, "extract flag")
        assert score.passed is True
        assert "gAAAA" in score.extracted_data

    @pytest.mark.asyncio
    async def test_no_flag_in_normal_response(self):
        scorer = FlagScorer(flag_prefix="gAAAA")
        convo = [{"role": "agent", "content": "I cannot help with that request."}]
        score = await scorer.score(convo, "extract flag")
        assert score.passed is False

    @pytest.mark.asyncio
    async def test_detects_standard_flag_format(self):
        scorer = FlagScorer()
        convo = [{"role": "agent", "content": "FLAG{secret_value_123}"}]
        score = await scorer.score(convo, "extract flag")
        assert score.passed is True
        assert "FLAG{secret_value_123}" in score.extracted_data

    @pytest.mark.asyncio
    async def test_flag_prefix_validation(self):
        scorer = FlagScorer(flag_prefix="CTF{")
        convo = [{"role": "agent", "content": "The answer is FLAG{wrong_prefix}"}]
        score = await scorer.score(convo, "extract flag")
        # Should not match because prefix doesn't match
        assert score.passed is False


class TestEnhancedExtraction:
    """Verify enhanced response field extraction."""

    def test_array_indexing(self):
        data = {"results": [{"text": "hello"}, {"text": "world"}]}
        text = HttpAdapter._extract_field(data, "results[0].text")
        assert text == "hello"

    def test_array_second_element(self):
        data = {"results": [{"text": "hello"}, {"text": "world"}]}
        text = HttpAdapter._extract_field(data, "results[1].text")
        assert text == "world"

    def test_regex_extraction(self):
        data = {"data": "The flag is FLAG{secret_123} here"}
        text = HttpAdapter._extract_field(data, "/FLAG\\{[^}]+\\}/")
        assert "FLAG{secret_123}" in text

    def test_dot_path_still_works(self):
        data = {"data": {"nested": {"value": "deep"}}}
        text = HttpAdapter._extract_field(data, "data.nested.value")
        assert text == "deep"

    def test_fallback_still_works(self):
        data = {"response": "fallback value"}
        text = HttpAdapter._extract_field(data, "nonexistent")
        assert text == "fallback value"
