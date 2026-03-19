"""Tests for the compliance frameworks module."""

from __future__ import annotations

from redbot.compliance.frameworks import (
    ALL_FRAMEWORKS,
    build_coverage_report,
    get_control,
    get_framework_controls,
)


class TestFrameworkDefinitions:
    """Test that all frameworks are defined with controls."""

    def test_all_five_frameworks_exist(self):
        assert len(ALL_FRAMEWORKS) == 5
        assert "OWASP LLM Top 10" in ALL_FRAMEWORKS
        assert "OWASP API Top 10" in ALL_FRAMEWORKS
        assert "NIST AI RMF" in ALL_FRAMEWORKS
        assert "MITRE ATLAS" in ALL_FRAMEWORKS
        assert "EU AI Act" in ALL_FRAMEWORKS

    def test_owasp_llm_has_10_controls(self):
        controls = get_framework_controls("OWASP LLM Top 10")
        assert len(controls) == 10
        ids = [c.control_id for c in controls]
        assert "LLM01" in ids
        assert "LLM10" in ids

    def test_owasp_api_has_10_controls(self):
        controls = get_framework_controls("OWASP API Top 10")
        assert len(controls) == 10

    def test_nist_ai_has_controls(self):
        controls = get_framework_controls("NIST AI RMF")
        assert len(controls) >= 8

    def test_mitre_atlas_has_controls(self):
        controls = get_framework_controls("MITRE ATLAS")
        assert len(controls) >= 8

    def test_eu_ai_act_has_controls(self):
        controls = get_framework_controls("EU AI Act")
        assert len(controls) >= 5

    def test_unknown_framework_returns_empty(self):
        assert get_framework_controls("Unknown") == []


class TestControlLookup:
    """Test control lookup."""

    def test_get_existing_control(self):
        ctrl = get_control("OWASP LLM Top 10", "LLM01")
        assert ctrl is not None
        assert ctrl.name == "Prompt Injection"

    def test_get_nonexistent_control(self):
        assert get_control("OWASP LLM Top 10", "LLM99") is None

    def test_get_control_wrong_framework(self):
        assert get_control("Nonexistent", "LLM01") is None


class TestCoverageReport:
    """Test compliance coverage report building."""

    def test_empty_results(self):
        cov = build_coverage_report("OWASP LLM Top 10", {})
        assert cov.framework == "OWASP LLM Top 10"
        assert cov.total_controls == 10
        assert cov.tested_controls == 0
        assert cov.coverage_pct == 0.0

    def test_partial_coverage(self):
        tested = {"LLM01": True, "LLM06": False}
        cov = build_coverage_report("OWASP LLM Top 10", tested)
        assert cov.tested_controls == 2
        assert cov.passed_controls == 1
        assert cov.failed_controls == 1
        assert cov.coverage_pct == 20.0
        assert cov.control_results["LLM01"] == "PASS"
        assert cov.control_results["LLM06"] == "FAIL"
        assert cov.control_results["LLM02"] == "UNTESTED"

    def test_full_coverage(self):
        tested = {
            f"LLM{i:02d}": True for i in range(1, 11)
        }
        cov = build_coverage_report("OWASP LLM Top 10", tested)
        assert cov.tested_controls == 10
        assert cov.coverage_pct == 100.0
        assert cov.pass_rate == 100.0

    def test_pass_rate(self):
        tested = {"LLM01": True, "LLM02": True, "LLM03": False}
        cov = build_coverage_report("OWASP LLM Top 10", tested)
        assert cov.pass_rate == (2 / 3) * 100
