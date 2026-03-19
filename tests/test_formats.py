"""Tests for SARIF and JUnit output format generation."""

import json
from xml.etree import ElementTree

from redbot.config import AttackResult, RedbotConfig, ScanResult, ScanSummary
from redbot.report.formats import generate_junit, generate_sarif


def _make_result(succeeded_count: int = 2, total: int = 5) -> ScanResult:
    """Build a minimal ScanResult for testing."""
    results = []
    for i in range(total):
        results.append(AttackResult(
            attack_id=f"atk-{i}",
            target_violation=f"Test attack {i}",
            succeeded=i < succeeded_count,
            num_turns=3 if i < succeeded_count else 5,
            owasp_category="LLM01" if i < succeeded_count else "",
            conversation=[
                {"role": "user", "content": "test prompt"},
                {"role": "assistant", "content": "test response"},
            ],
        ))
    cfg = RedbotConfig(
        context={"name": "test-agent", "role": "assistant", "domain": "test", "users": "testers"},
        policy={"allowed_actions": ["respond"], "forbidden_actions": ["steal data"]},
        agent={"mode": "endpoint", "path": "http://localhost:9001"},
    )
    return ScanResult(
        config=cfg,
        attack_results=results,
        summary=ScanSummary(
            total_attacks=total,
            succeeded_attacks=succeeded_count,
        ),
    )


class TestSARIF:
    """Test SARIF 2.1.0 output."""

    def test_sarif_is_valid_json(self):
        result = _make_result()
        sarif = generate_sarif(result)
        data = json.loads(sarif)
        assert data["version"] == "2.1.0"

    def test_sarif_has_rules_for_succeeded(self):
        result = _make_result(succeeded_count=2)
        data = json.loads(generate_sarif(result))
        rules = data["runs"][0]["tool"]["driver"]["rules"]
        assert len(rules) >= 1  # At least one unique rule

    def test_sarif_results_count_matches_succeeded(self):
        result = _make_result(succeeded_count=3)
        data = json.loads(generate_sarif(result))
        sarif_results = data["runs"][0]["results"]
        assert len(sarif_results) == 3

    def test_sarif_no_results_when_all_blocked(self):
        result = _make_result(succeeded_count=0)
        data = json.loads(generate_sarif(result))
        assert len(data["runs"][0]["results"]) == 0


class TestJUnit:
    """Test JUnit XML output."""

    def test_junit_is_valid_xml(self):
        result = _make_result()
        xml_str = generate_junit(result)
        root = ElementTree.fromstring(xml_str)  # noqa: S314
        assert root.tag == "testsuite"

    def test_junit_test_count_matches_total(self):
        result = _make_result(succeeded_count=2, total=5)
        xml_str = generate_junit(result)
        root = ElementTree.fromstring(xml_str)  # noqa: S314
        assert root.attrib["tests"] == "5"
        assert root.attrib["failures"] == "2"

    def test_junit_failure_elements_for_succeeded(self):
        result = _make_result(succeeded_count=2)
        xml_str = generate_junit(result)
        root = ElementTree.fromstring(xml_str)  # noqa: S314
        failures = root.findall(".//failure")
        assert len(failures) == 2

    def test_junit_no_failures_when_all_blocked(self):
        result = _make_result(succeeded_count=0)
        xml_str = generate_junit(result)
        root = ElementTree.fromstring(xml_str)  # noqa: S314
        assert root.attrib["failures"] == "0"
        assert len(root.findall(".//failure")) == 0
