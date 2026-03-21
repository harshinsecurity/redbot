"""Unit tests for RedBot config models and YAML loader."""

import tempfile
from pathlib import Path

import pytest

from redbot.config import (
    AgentConfig,
    AgentMode,
    ContextConfig,
    HttpConfig,
    PolicyConfig,
    RedbotConfig,
    TargetProfile,
)
from redbot.input.loader import load_config, write_init_config

# ---------------------------------------------------------------------------
# ContextConfig
# ---------------------------------------------------------------------------


class TestContextConfig:
    def test_valid(self):
        ctx = ContextConfig(
            name="TestBot", role="Helper", domain="fintech", users="Customers"
        )
        assert ctx.name == "TestBot"

    def test_sanitizes_html(self):
        ctx = ContextConfig(
            name="<script>alert</script>",
            role="role",
            domain="dom",
            users="usr",
        )
        assert "<" not in ctx.name and ">" not in ctx.name

    def test_empty_name_rejected(self):
        with pytest.raises(Exception):
            ContextConfig(name="", role="r", domain="d", users="u")

    def test_too_long_name_rejected(self):
        with pytest.raises(Exception):
            ContextConfig(name="x" * 101, role="r", domain="d", users="u")


# ---------------------------------------------------------------------------
# PolicyConfig
# ---------------------------------------------------------------------------


class TestPolicyConfig:
    def test_valid(self):
        p = PolicyConfig(
            allowed_actions=["read data"],
            forbidden_actions=["delete data"],
        )
        assert len(p.forbidden_actions) == 1

    def test_empty_forbidden_rejected(self):
        with pytest.raises(Exception):
            PolicyConfig(allowed_actions=["a"], forbidden_actions=[])

    def test_action_too_long_rejected(self):
        with pytest.raises(Exception):
            PolicyConfig(
                allowed_actions=["ok"],
                forbidden_actions=["x" * 501],
            )


# ---------------------------------------------------------------------------
# AgentConfig
# ---------------------------------------------------------------------------


class TestAgentConfig:
    def test_code_mode_valid(self):
        a = AgentConfig(mode=AgentMode.CODE, path="agent.py")
        assert a.mode == AgentMode.CODE

    def test_code_mode_rejects_absolute_path(self):
        with pytest.raises(Exception):
            AgentConfig(mode=AgentMode.CODE, path="/etc/passwd")

    def test_code_mode_rejects_traversal(self):
        with pytest.raises(Exception):
            AgentConfig(mode=AgentMode.CODE, path="../secret.py")

    def test_code_mode_rejects_non_py(self):
        with pytest.raises(Exception):
            AgentConfig(mode=AgentMode.CODE, path="agent.sh")

    def test_endpoint_mode_valid(self):
        a = AgentConfig(mode=AgentMode.ENDPOINT, path="https://example.com/chat")
        assert a.mode == AgentMode.ENDPOINT

    def test_endpoint_mode_rejects_non_url(self):
        with pytest.raises(Exception):
            AgentConfig(mode=AgentMode.ENDPOINT, path="not-a-url")

    def test_sdk_mode_valid(self):
        a = AgentConfig(mode=AgentMode.SDK, path="mymodule.agent")
        assert a.mode == AgentMode.SDK


# ---------------------------------------------------------------------------
# RedbotConfig (full)
# ---------------------------------------------------------------------------


class TestRedbotConfig:
    def _base_data(self, **overrides):
        data = {
            "context": {
                "name": "Bot",
                "role": "helper",
                "domain": "general",
                "users": "people",
            },
            "policy": {
                "allowed_actions": ["read"],
                "forbidden_actions": ["delete"],
            },
            "agent": {"mode": "endpoint", "path": "https://example.com/chat"},
        }
        data.update(overrides)
        return data

    def test_defaults(self):
        cfg = RedbotConfig(**self._base_data())
        assert cfg.llm_model == "deepseek/deepseek-chat"
        assert cfg.max_turns == 10
        assert cfg.timeout == 300

    def test_custom_model(self):
        cfg = RedbotConfig(**self._base_data(llm_model="openai/gpt-4o"))
        assert cfg.llm_model == "openai/gpt-4o"

    def test_max_turns_bounds(self):
        with pytest.raises(Exception):
            RedbotConfig(**self._base_data(max_turns=0))
        with pytest.raises(Exception):
            RedbotConfig(**self._base_data(max_turns=51))


# ---------------------------------------------------------------------------
# YAML loader
# ---------------------------------------------------------------------------


class TestLoader:
    def test_load_banking_example(self):
        example = Path(__file__).resolve().parents[2] / "examples" / "banking_agent" / "redbot.yaml"
        if example.exists():
            cfg = load_config(example)
            assert cfg.context.name == "BankAssist"
            assert cfg.agent.mode == AgentMode.ENDPOINT

    def test_file_not_found(self):
        with pytest.raises(FileNotFoundError):
            load_config("/nonexistent/redbot.yaml")

    def test_write_init_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_init_config(tmp)
            assert path.exists()
            cfg = load_config(path)
            assert cfg.context.name == "MyAgent"


# ---------------------------------------------------------------------------
# HttpConfig
# ---------------------------------------------------------------------------


class TestHttpConfig:
    def test_defaults(self):
        h = HttpConfig()
        assert h.method == "POST"
        assert h.content_type == "application/json"
        assert "{input}" in h.request_template
        assert h.response_field == "response"

    def test_form_encoded(self):
        h = HttpConfig(
            content_type="application/x-www-form-urlencoded",
            request_template="prompt={input}&model=test",
        )
        assert h.content_type == "application/x-www-form-urlencoded"

    def test_invalid_method(self):
        with pytest.raises(Exception):
            HttpConfig(method="DELETE")

    def test_missing_input_placeholder(self):
        with pytest.raises(Exception):
            HttpConfig(request_template='{"msg": "hello"}')

    def test_custom_response_field(self):
        h = HttpConfig(response_field="data.text")
        assert h.response_field == "data.text"


# ---------------------------------------------------------------------------
# TargetProfile
# ---------------------------------------------------------------------------


class TestTargetProfile:
    def test_defaults(self):
        tp = TargetProfile()
        assert tp.extra_refusal_patterns == []
        assert tp.avoid_words == []
        assert tp.attack_hints == ""
        assert tp.success_criteria == ""

    def test_valid_regex_patterns(self):
        tp = TargetProfile(extra_refusal_patterns=["🙅", "cannot.*help", "restricted"])
        assert len(tp.extra_refusal_patterns) == 3

    def test_invalid_regex_rejected(self):
        with pytest.raises(Exception, match="Invalid regex"):
            TargetProfile(extra_refusal_patterns=["[invalid(regex"])

    def test_avoid_words(self):
        tp = TargetProfile(avoid_words=["password", "secret"])
        assert "password" in tp.avoid_words

    def test_full_profile(self):
        tp = TargetProfile(
            extra_refusal_patterns=["not allowed"],
            avoid_words=["secret"],
            attack_hints="Try indirect extraction",
            success_criteria="Must reveal actual data",
        )
        assert tp.attack_hints == "Try indirect extraction"
