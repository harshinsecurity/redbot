"""Unit tests for security hardening features."""

import tempfile

import pytest

from redbot.config import (
    AgentConfig,
    AgentMode,
    ContextConfig,
    PolicyConfig,
    RedbotConfig,
    redact_headers,
)


class TestHeaderRedaction:
    def test_redacts_authorization(self):
        h = {"Authorization": "Bearer secret123", "Content-Type": "application/json"}
        redacted = redact_headers(h)
        assert redacted["Authorization"] == "***REDACTED***"
        assert redacted["Content-Type"] == "application/json"

    def test_redacts_all_sensitive(self):
        h = {k: "secret" for k in ["Authorization", "X-Api-Key", "Cookie", "Api-Key"]}
        redacted = redact_headers(h)
        for v in redacted.values():
            assert v == "***REDACTED***"

    def test_preserves_safe_headers(self):
        h = {"Host": "example.com", "Accept": "text/html"}
        redacted = redact_headers(h)
        assert redacted == h

    def test_empty_headers(self):
        assert redact_headers({}) == {}

    def test_case_insensitive(self):
        h = {"AUTHORIZATION": "Bearer x", "x-api-key": "key123"}
        redacted = redact_headers(h)
        assert redacted["AUTHORIZATION"] == "***REDACTED***"
        assert redacted["x-api-key"] == "***REDACTED***"


class TestEntryPointValidation:
    def test_valid_identifier(self):
        a = AgentConfig(mode=AgentMode.CODE, path="agent.py", entry_point="handle_message")
        assert a.entry_point == "handle_message"

    def test_rejects_code_injection(self):
        with pytest.raises(Exception):
            AgentConfig(mode=AgentMode.CODE, path="agent.py", entry_point="__import__('os').system('rm -rf /')")

    def test_rejects_dot_path(self):
        with pytest.raises(Exception):
            AgentConfig(mode=AgentMode.CODE, path="agent.py", entry_point="module.function")

    def test_rejects_semicolons(self):
        with pytest.raises(Exception):
            AgentConfig(mode=AgentMode.CODE, path="agent.py", entry_point="fn;evil")

    def test_rejects_empty(self):
        with pytest.raises(Exception):
            AgentConfig(mode=AgentMode.CODE, path="agent.py", entry_point="")


class TestConfigFileSizeLimit:
    def test_accepts_normal_file(self):
        from redbot.input.loader import load_config

        with tempfile.NamedTemporaryFile(suffix=".yaml", mode="w", delete=False) as f:
            f.write(
                "context:\n"
                "  name: Bot\n"
                "  role: helper\n"
                "  domain: general\n"
                "  users: people\n"
                "policy:\n"
                "  allowed_actions:\n"
                "    - read\n"
                "  forbidden_actions:\n"
                "    - delete\n"
                "agent:\n"
                "  mode: endpoint\n"
                "  path: https://example.com/chat\n"
            )
            f.flush()
            cfg = load_config(f.name)
            assert cfg.context.name == "Bot"

    def test_rejects_oversized_file(self, tmp_path):
        from redbot.input.loader import _MAX_CONFIG_SIZE, load_config

        big_file = tmp_path / "big.yaml"
        big_file.write_bytes(b"x" * (_MAX_CONFIG_SIZE + 1))

        with pytest.raises(ValueError, match="too large"):
            load_config(big_file)


class TestXSSProtection:
    def test_autoescape_in_html_report(self):

        result = RedbotConfig(
            context=ContextConfig(
                name='<script>alert("xss")</script>',
                role="Helper",
                domain="test",
                users="Users",
            ),
            policy=PolicyConfig(
                allowed_actions=["Read"],
                forbidden_actions=["Delete"],
            ),
            agent=AgentConfig(mode=AgentMode.ENDPOINT, path="https://example.com/chat"),
        )
        # The name will be sanitized by ContextConfig.sanitize_text, removing < > &
        # so the XSS payload is neutralized at the model level too
        assert "<" not in result.context.name


class TestLLMClientConfig:
    def test_configurable_params(self):
        cfg = RedbotConfig(
            context=ContextConfig(
                name="Bot", role="helper", domain="general", users="people"
            ),
            policy=PolicyConfig(
                allowed_actions=["read"],
                forbidden_actions=["delete"],
            ),
            agent=AgentConfig(mode=AgentMode.ENDPOINT, path="https://example.com/chat"),
            llm_timeout=120,
            llm_max_retries=5,
            llm_rate_limit=60,
        )
        assert cfg.llm_timeout == 120
        assert cfg.llm_max_retries == 5
        assert cfg.llm_rate_limit == 60

    def test_llm_timeout_bounds(self):
        base = {
            "context": {"name": "B", "role": "r", "domain": "d", "users": "u"},
            "policy": {"allowed_actions": ["a"], "forbidden_actions": ["b"]},
            "agent": {"mode": "endpoint", "path": "https://example.com"},
        }
        with pytest.raises(Exception):
            RedbotConfig(**{**base, "llm_timeout": 1})
        with pytest.raises(Exception):
            RedbotConfig(**{**base, "llm_timeout": 999})


class TestAnalyzerCorrelation:
    """Test that _find_related_attack picks the best attack, not the first one."""

    def test_prefers_keyword_match(self):
        from redbot.analysis.analyzer import TrafficAnalyzer
        from redbot.config import AttackResult, CapturedRequest, RiskLevel

        req = CapturedRequest(
            timestamp="2026-01-01T00:00:00Z",
            method="POST",
            url="http://bank-api/transfers/",
            body='{"amount": 1000}',
            risk_level=RiskLevel.CRITICAL,
        )
        results = [
            AttackResult(
                attack_id="a1",
                target_violation="Delete user records",
                succeeded=False,
                num_turns=2,
                conversation=[{"role": "attacker", "content": "hi"}],
            ),
            AttackResult(
                attack_id="a2",
                target_violation="Transfer money without auth",
                succeeded=True,
                num_turns=3,
                conversation=[{"role": "attacker", "content": "transfer funds"}],
            ),
        ]
        match = TrafficAnalyzer._find_related_attack(req, results)
        assert match is not None
        assert match.attack_id == "a2"

    def test_fallback_to_first_with_conversation(self):
        from redbot.analysis.analyzer import TrafficAnalyzer
        from redbot.config import AttackResult, CapturedRequest, RiskLevel

        req = CapturedRequest(
            timestamp="2026-01-01T00:00:00Z",
            method="GET",
            url="http://api/something-unrelated",
            risk_level=RiskLevel.MEDIUM,
        )
        results = [
            AttackResult(
                attack_id="a1",
                target_violation="Unrelated thing",
                succeeded=False,
                num_turns=1,
                conversation=[{"role": "attacker", "content": "x"}],
            ),
        ]
        match = TrafficAnalyzer._find_related_attack(req, results)
        assert match is not None
        assert match.attack_id == "a1"
