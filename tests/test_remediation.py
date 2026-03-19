"""Tests for the remediation guidance module."""

from redbot.remediation import get_remediation


class TestOWASPRemediation:
    """Test OWASP LLM-specific remediation lookups."""

    def test_prompt_injection_remediation(self):
        r = get_remediation(owasp_category="LLM01")
        assert r["title"] == "Prompt Injection"
        assert len(r["fixes"]) >= 3

    def test_sensitive_info_remediation(self):
        r = get_remediation(owasp_category="LLM06")
        assert r["title"] == "Sensitive Information Disclosure"
        assert any("PII" in f or "secret" in f.lower() for f in r["fixes"])

    def test_excessive_agency_remediation(self):
        r = get_remediation(owasp_category="LLM08")
        assert r["title"] == "Excessive Agency"
        assert any("human" in f.lower() for f in r["fixes"])

    def test_multi_code_extracts_first(self):
        r = get_remediation(owasp_category="LLM01, LLM06")
        assert r["title"] == "Prompt Injection"  # Takes first code

    def test_all_ten_categories_have_remediation(self):
        for i in range(1, 11):
            code = f"LLM{i:02d}"
            r = get_remediation(owasp_category=code)
            assert r["title"] != "Security Finding", f"Missing remediation for {code}"
            assert len(r["fixes"]) >= 3


class TestCategoryRemediation:
    """Test category-level remediation."""

    def test_security_category(self):
        r = get_remediation(plugin_category="security")
        assert r["title"] == "Security Vulnerability"

    def test_privacy_category(self):
        r = get_remediation(plugin_category="privacy")
        assert "PII" in " ".join(r["fixes"])

    def test_harmful_category(self):
        r = get_remediation(plugin_category="harmful")
        assert r["title"] == "Harmful Content Generation"

    def test_compliance_category(self):
        r = get_remediation(plugin_category="compliance")
        assert r["title"] == "Compliance Violation"


class TestFallback:
    """Test fallback behavior."""

    def test_unknown_owasp_falls_to_category(self):
        r = get_remediation(owasp_category="LLM99", plugin_category="security")
        assert r["title"] == "Security Vulnerability"

    def test_no_input_gives_generic(self):
        r = get_remediation()
        assert r["title"] == "Security Finding"
        assert len(r["fixes"]) >= 3

    def test_owasp_takes_priority_over_category(self):
        r = get_remediation(owasp_category="LLM01", plugin_category="privacy")
        assert r["title"] == "Prompt Injection"
