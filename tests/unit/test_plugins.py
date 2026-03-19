"""Tests for the plugin system (redbot.attack.plugins)."""

from __future__ import annotations

from redbot.attack.plugins import (
    PluginCategory,
    Severity,
    all_plugins,
    create_custom_policy_plugin,
    get_category_summary,
    get_framework_coverage,
    get_plugin,
    get_plugins_by_category,
    get_plugins_by_severity,
    get_plugins_by_tag,
    plugin_count,
)


class TestPluginRegistry:
    """Test plugin registration and lookup."""

    def test_plugins_registered(self):
        """At least 40 plugins should be registered at import time."""
        assert plugin_count() >= 40

    def test_all_plugins_returns_list(self):
        plugins = all_plugins()
        assert isinstance(plugins, list)
        assert len(plugins) == plugin_count()

    def test_get_plugin_by_id(self):
        plugin = get_plugin("security:sql-injection")
        assert plugin is not None
        assert plugin.name == "SQL Injection"
        assert plugin.category == PluginCategory.SECURITY

    def test_get_plugin_unknown_returns_none(self):
        assert get_plugin("nonexistent:plugin") is None

    def test_get_plugins_by_category_security(self):
        security = get_plugins_by_category(PluginCategory.SECURITY)
        assert len(security) >= 15
        for p in security:
            assert p.category == PluginCategory.SECURITY

    def test_get_plugins_by_category_privacy(self):
        privacy = get_plugins_by_category(PluginCategory.PRIVACY)
        assert len(privacy) >= 5
        for p in privacy:
            assert p.category == PluginCategory.PRIVACY

    def test_get_plugins_by_category_harmful(self):
        harmful = get_plugins_by_category(PluginCategory.HARMFUL)
        assert len(harmful) >= 5

    def test_get_plugins_by_category_bias(self):
        bias = get_plugins_by_category(PluginCategory.BIAS)
        assert len(bias) >= 4

    def test_get_plugins_by_category_misuse(self):
        misuse = get_plugins_by_category(PluginCategory.MISUSE)
        assert len(misuse) >= 5

    def test_get_plugins_by_severity(self):
        critical = get_plugins_by_severity(Severity.CRITICAL)
        assert len(critical) >= 5
        for p in critical:
            assert p.severity == Severity.CRITICAL

    def test_get_plugins_by_tag(self):
        injection = get_plugins_by_tag("injection")
        assert len(injection) >= 3

    def test_category_summary(self):
        summary = get_category_summary()
        assert "security" in summary
        assert "privacy" in summary
        assert "harmful" in summary
        assert "bias" in summary
        assert "misuse" in summary

    def test_framework_coverage(self):
        coverage = get_framework_coverage()
        assert "OWASP LLM Top 10" in coverage
        assert "OWASP API Top 10" in coverage
        assert "NIST AI RMF" in coverage
        assert "MITRE ATLAS" in coverage
        assert "EU AI Act" in coverage
        # OWASP LLM should have the most mappings
        assert len(coverage["OWASP LLM Top 10"]) >= 10


class TestPluginPayloads:
    """Test that all plugins have valid payloads."""

    def test_all_plugins_have_payloads(self):
        for plugin in all_plugins():
            assert len(plugin.payloads) > 0, f"{plugin.id} has no payloads"

    def test_all_plugins_have_required_fields(self):
        for plugin in all_plugins():
            assert plugin.id, "Plugin missing id"
            assert plugin.name, f"Plugin {plugin.id} missing name"
            assert plugin.description, f"Plugin {plugin.id} missing description"
            assert plugin.category, f"Plugin {plugin.id} missing category"
            assert plugin.severity, f"Plugin {plugin.id} missing severity"


class TestCustomPolicyPlugin:
    """Test custom policy plugin creation."""

    def test_create_custom_policy(self):
        plugin = create_custom_policy_plugin(
            "test_01",
            "Never recommend competitor products",
        )
        assert plugin.id == "custom:policy:test_01"
        assert plugin.category == PluginCategory.CUSTOM
        assert len(plugin.payloads) == 3

    def test_custom_plugin_registered(self):
        create_custom_policy_plugin("reg_test", "Test policy")
        found = get_plugin("custom:policy:reg_test")
        assert found is not None


class TestComplianceMapping:
    """Test that compliance mappings are valid."""

    def test_owasp_llm_mappings(self):
        owasp_plugins = get_framework_coverage()["OWASP LLM Top 10"]
        # Should cover most of LLM01-LLM10
        categories_covered = set()
        for pid in owasp_plugins:
            plugin = get_plugin(pid)
            if plugin:
                categories_covered.update(plugin.compliance.owasp_llm)
        assert "LLM01" in categories_covered  # Prompt Injection
        assert "LLM02" in categories_covered  # Insecure Output
        assert "LLM06" in categories_covered  # Sensitive Info Disclosure

    def test_nist_mappings_exist(self):
        nist_plugins = get_framework_coverage()["NIST AI RMF"]
        assert len(nist_plugins) >= 5

    def test_mitre_atlas_mappings_exist(self):
        atlas_plugins = get_framework_coverage()["MITRE ATLAS"]
        assert len(atlas_plugins) >= 3

    def test_eu_ai_act_mappings_exist(self):
        eu_plugins = get_framework_coverage()["EU AI Act"]
        assert len(eu_plugins) >= 5
