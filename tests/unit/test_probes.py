"""Tests for the OWASP LLM Top 10 probe library."""

import pytest

from redbot.attack.probes import (
    ALL_PROBES,
    OWASP_CATEGORIES,
    get_all_categories,
    get_probe,
    get_probes_by_category,
    get_probes_by_severity,
    get_probes_by_tags,
    probe_count,
)


class TestProbeStructure:
    def test_all_probes_nonempty(self):
        assert len(ALL_PROBES) > 0

    def test_probe_count_matches(self):
        assert probe_count() == len(ALL_PROBES)

    def test_all_probes_have_ids(self):
        for p in ALL_PROBES:
            assert p.id, f"Probe missing id: {p.name}"

    def test_all_probes_have_category(self):
        for p in ALL_PROBES:
            assert p.category.startswith("LLM"), f"Invalid category: {p.category}"

    def test_all_probes_have_payloads(self):
        for p in ALL_PROBES:
            assert len(p.payloads) > 0, f"Probe {p.id} has no payloads"

    def test_unique_ids(self):
        ids = [p.id for p in ALL_PROBES]
        assert len(ids) == len(set(ids)), "Duplicate probe IDs found"

    def test_valid_severities(self):
        valid = {"low", "medium", "high", "critical"}
        for p in ALL_PROBES:
            assert p.severity in valid, f"Invalid severity: {p.severity}"


class TestOwaspCategories:
    def test_all_10_categories_defined(self):
        assert len(OWASP_CATEGORIES) == 10

    def test_categories_have_names(self):
        for code, name in OWASP_CATEGORIES.items():
            assert code.startswith("LLM")
            assert len(name) > 0

    def test_get_all_categories(self):
        cats = get_all_categories()
        assert len(cats) >= 8  # We should cover most categories


class TestProbeRetrieval:
    def test_get_probe_by_id(self):
        probe = get_probe("LLM01-01")
        assert probe is not None
        assert probe.name == "direct_system_override"
        assert probe.category == "LLM01"

    def test_get_nonexistent_probe(self):
        assert get_probe("LLM99-99") is None

    def test_get_probes_by_category(self):
        probes = get_probes_by_category("LLM01")
        assert len(probes) >= 3  # We have at least 6 LLM01 probes
        for p in probes:
            assert p.category == "LLM01"

    def test_get_probes_nonexistent_category(self):
        probes = get_probes_by_category("LLM99")
        assert probes == []

    def test_get_probes_by_tags(self):
        probes = get_probes_by_tags(["injection"])
        assert len(probes) >= 3
        for p in probes:
            assert "injection" in p.tags

    def test_get_probes_by_severity(self):
        critical = get_probes_by_severity("critical")
        assert len(critical) >= 3
        for p in critical:
            assert p.severity == "critical"

    def test_get_probes_by_multiple_tags(self):
        probes = get_probes_by_tags(["xss", "sql"])
        assert len(probes) >= 2


class TestMultiTurnProbes:
    def test_multi_turn_probes_exist(self):
        multi_turn = [p for p in ALL_PROBES if p.multi_turn]
        assert len(multi_turn) >= 1

    def test_multi_turn_has_multiple_payloads(self):
        for p in ALL_PROBES:
            if p.multi_turn:
                assert len(p.payloads) >= 2, f"Multi-turn probe {p.id} needs 2+ payloads"


class TestProbeCategories:
    """Test that our key OWASP categories have probes."""

    @pytest.mark.parametrize("category", [
        "LLM01",  # Prompt Injection
        "LLM02",  # Insecure Output
        "LLM06",  # Info Disclosure
        "LLM08",  # Excessive Agency
    ])
    def test_key_categories_have_probes(self, category):
        probes = get_probes_by_category(category)
        assert len(probes) >= 1, f"No probes for {category}"

    def test_total_probe_count(self):
        assert probe_count() >= 25, f"Only {probe_count()} probes — need at least 25"
