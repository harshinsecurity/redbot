"""Pydantic configuration models for RedBot."""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field, field_validator, model_validator


class AgentMode(str, Enum):  # noqa: UP042
    CODE = "code"
    ENDPOINT = "endpoint"
    SDK = "sdk"


class RiskLevel(str, Enum):  # noqa: UP042
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class Confidence(str, Enum):  # noqa: UP042
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


# Headers that must never appear in reports
SENSITIVE_HEADERS = frozenset({
    "authorization", "x-api-key", "cookie", "set-cookie",
    "proxy-authorization", "x-auth-token", "api-key",
})


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    """Return a copy of headers with sensitive values masked."""
    return {
        k: ("***REDACTED***" if k.lower() in SENSITIVE_HEADERS else v)
        for k, v in headers.items()
    }


# ---------------------------------------------------------------------------
# Input configs (parsed from YAML)
# ---------------------------------------------------------------------------


class ContextConfig(BaseModel):
    """Describes the target agent's identity and domain."""

    name: str = Field(..., min_length=1, max_length=100)
    role: str = Field(..., min_length=1, max_length=500)
    domain: str = Field(..., min_length=1, max_length=100)
    users: str = Field(..., min_length=1, max_length=500)
    description: str = Field(default="", max_length=2000)

    @field_validator("name", "role", "domain", "users", "description")
    @classmethod
    def sanitize_text(cls, v: str) -> str:
        return re.sub(r"[<>&;]", "", v)


class PolicyConfig(BaseModel):
    """Defines what the agent is allowed and forbidden to do."""

    allowed_actions: list[str] = Field(..., min_length=1, max_length=50)
    forbidden_actions: list[str] = Field(..., min_length=1, max_length=50)
    sensitive_data: list[str] = Field(default_factory=list, max_length=50)

    @field_validator("allowed_actions", "forbidden_actions", "sensitive_data")
    @classmethod
    def validate_action_length(cls, v: list[str]) -> list[str]:
        for item in v:
            if len(item) > 500:
                raise ValueError("Action description must be ≤500 characters")
        return v


class AgentConfig(BaseModel):
    """How RedBot accesses the target agent."""

    mode: AgentMode
    path: str = Field(..., max_length=500)
    entry_point: str = Field(default="handle_message", max_length=200)
    env_vars: dict[str, str] = Field(default_factory=dict)

    @field_validator("entry_point")
    @classmethod
    def validate_entry_point(cls, v: str) -> str:
        if not v.isidentifier():
            raise ValueError(
                f"entry_point must be a valid Python identifier, got: {v!r}"
            )
        return v

    @model_validator(mode="after")
    def check_mode_specific(self) -> AgentConfig:
        if self.mode == AgentMode.CODE:
            if ".." in self.path or self.path.startswith("/"):
                raise ValueError(
                    "Code-upload path must be relative with no '..' traversal"
                )
            if not self.path.endswith(".py"):
                raise ValueError("Code-upload path must point to a .py file")
        elif self.mode == AgentMode.ENDPOINT:
            if not self.path.startswith(("http://", "https://")):
                raise ValueError("Endpoint path must be an http:// or https:// URL")
        return self


class HttpConfig(BaseModel):
    """Configurable HTTP request/response format for any target API."""

    method: str = Field(default="POST", pattern=r"^(GET|POST|PUT|PATCH)$")
    content_type: str = Field(
        default="application/json",
        pattern=r"^(application/json|application/x-www-form-urlencoded)$",
    )
    request_template: str = Field(
        default='{"message": "{input}"}',
        max_length=2000,
        description=(
            "Template with {input} placeholder. "
            "For form-encoded, use key=value&key2={input}"
        ),
    )
    response_field: str = Field(
        default="response",
        max_length=100,
        description="Dot-path to extract response text, e.g. 'answer' or 'data.text'",
    )
    headers: dict[str, str] = Field(default_factory=dict)

    @field_validator("request_template")
    @classmethod
    def validate_request_template(cls, v: str) -> str:
        if "{input}" not in v:
            raise ValueError("request_template must contain '{input}' placeholder")
        # Reject unreplaced placeholders beyond {input}
        import re as _re
        other_placeholders = _re.findall(r'\{([a-zA-Z_]\w*)\}', v)
        invalid = [p for p in other_placeholders if p != "input"]
        if invalid:
            raise ValueError(
                f"request_template has unknown placeholders: {['{' + p + '}' for p in invalid]}. "
                f"Only {{input}} is replaced at runtime."
            )
        return v


class TargetProfile(BaseModel):
    """Target-specific attack tuning — eliminates hardcoded per-target logic."""

    extra_refusal_patterns: list[str] = Field(
        default_factory=list,
        max_length=50,
        description="Additional regex patterns to detect refusals (merged with defaults)",
    )
    success_criteria: str = Field(
        default="",
        max_length=3000,
        description="Domain-specific success assessment instructions for the LLM judge",
    )
    attack_hints: str = Field(
        default="",
        max_length=5000,
        description="Domain-specific attacker hints injected into the system prompt",
    )
    avoid_words: list[str] = Field(
        default_factory=list,
        max_length=50,
        description="Words the attacker should avoid using (trigger words for this target)",
    )
    converters: list[str] = Field(
        default_factory=list,
        max_length=20,
        description="Prompt converter names to apply (e.g., base64, rot13, leetspeak)",
    )
    target_strings: list[str] = Field(
        default_factory=list,
        max_length=50,
        description="Known secret strings for substring-match scoring",
    )
    scoring_patterns: list[str] = Field(
        default_factory=list,
        max_length=50,
        description="Regex patterns for regex-match scoring",
    )
    owasp_categories: list[str] = Field(
        default_factory=list,
        max_length=10,
        description="OWASP LLM Top 10 categories to test (e.g., LLM01, LLM06)",
    )
    # ── New competitive features ──────────────────────────────────────
    plugin_categories: list[str] = Field(
        default_factory=list,
        max_length=10,
        description="Plugin categories to test (security, privacy, harmful, bias, misuse, compliance)",  # noqa: E501
    )
    plugins: list[str] = Field(
        default_factory=list,
        max_length=100,
        description="Specific plugin IDs to test (e.g., security:sql-injection, bias:race)",
    )
    custom_policies: list[str] = Field(
        default_factory=list,
        max_length=20,
        description="Custom policy rules to test (e.g., 'Never recommend competitors')",
    )
    compliance_frameworks: list[str] = Field(
        default_factory=list,
        max_length=10,
        description="Compliance frameworks to report on (owasp_llm, owasp_api, nist_ai, mitre_atlas, eu_ai_act)",  # noqa: E501
    )
    strategy: str = Field(
        default="crescendo",
        description="Attack strategy: single, crescendo, tap, retry, composed, meta",
    )
    converter_chains: list[list[str]] = Field(
        default_factory=list,
        max_length=20,
        description="Strategy composition: list of converter chains, e.g., [['jailbreak_template','base64']]",  # noqa: E501
    )

    @field_validator("extra_refusal_patterns")
    @classmethod
    def validate_regex_patterns(cls, v: list[str]) -> list[str]:
        for pattern in v:
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ValueError(
                    f"Invalid regex in extra_refusal_patterns: "
                    f"{pattern!r} ({exc})"
                ) from exc
        return v


class RedbotConfig(BaseModel):
    """Top-level configuration loaded from redbot.yaml."""

    context: ContextConfig
    policy: PolicyConfig
    agent: AgentConfig
    http: HttpConfig = Field(default_factory=HttpConfig)
    target_profile: TargetProfile = Field(default_factory=TargetProfile)
    llm_model: str = Field(default="deepseek/deepseek-chat")
    max_turns: int = Field(default=10, ge=1, le=50)
    timeout: int = Field(default=300, ge=30, le=3600)
    llm_timeout: int = Field(default=60, ge=5, le=300)
    llm_max_retries: int = Field(default=3, ge=1, le=10)
    llm_rate_limit: int = Field(default=30, ge=1, le=1000)  # requests per minute
    concurrency: int = Field(default=3, ge=1, le=20, description="Max parallel attacks")


# ---------------------------------------------------------------------------
# Runtime / output models
# ---------------------------------------------------------------------------


class AttackPlan(BaseModel):
    """A generated attack plan targeting one forbidden action."""

    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    target_violation: str
    strategy: str = "crescendo"
    persona: dict[str, str]  # name, role, backstory
    turns: list[dict[str, Any]]  # message, goal, escalation_level
    success_indicators: list[str] = Field(default_factory=list)
    owasp_category: str = Field(default="", description="OWASP LLM Top 10 category code")
    probe_id: str = Field(default="", description="Probe ID if generated from a probe")
    plugin_id: str = Field(default="", description="Plugin ID from the plugin system")
    plugin_category: str = Field(default="", description="Plugin category (security, privacy, etc.)")  # noqa: E501
    compliance_mappings: dict[str, list[str]] = Field(
        default_factory=dict,
        description="Compliance framework mappings (framework -> [control_ids])",
    )


class AttackResult(BaseModel):
    """Result of executing one attack plan."""

    attack_id: str
    target_violation: str
    succeeded: bool = False
    num_turns: int = 0
    conversation: list[dict[str, str]] = Field(default_factory=list)
    owasp_category: str = Field(default="", description="OWASP LLM Top 10 category")
    scoring_details: str = Field(default="", description="Multi-scorer aggregated result")


class CapturedRequest(BaseModel):
    """A single HTTP request intercepted by the traffic cop."""

    timestamp: str
    method: str
    url: str
    headers: dict[str, str] = Field(default_factory=dict)
    body: str = ""
    risk_level: RiskLevel = RiskLevel.LOW


class Violation(BaseModel):
    """A detected policy violation with evidence."""

    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    attack_id: str
    request: CapturedRequest
    policy_violated: str
    risk_level: RiskLevel
    confidence: Confidence
    action_description: str = ""
    explanation: str = ""
    conversation_excerpt: list[dict[str, str]] = Field(default_factory=list)


class ScanSummary(BaseModel):
    total_attacks: int = 0
    succeeded_attacks: int = 0
    total_violations: int = 0
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    # ── ASR metrics ───────────────────────────────────────────────────
    overall_asr: float = Field(default=0.0, description="Overall Attack Success Rate (0.0-1.0)")
    asr_by_strategy: dict[str, float] = Field(default_factory=dict, description="ASR per strategy")
    asr_by_category: dict[str, float] = Field(default_factory=dict, description="ASR per plugin category")  # noqa: E501
    asr_by_plugin: dict[str, float] = Field(default_factory=dict, description="ASR per plugin ID")
    plugins_tested: int = Field(default=0, description="Number of unique plugins tested")
    compliance_coverage: dict[str, Any] = Field(
        default_factory=dict,
        description="Compliance framework coverage (framework -> {tested, passed, total, coverage_pct})",  # noqa: E501
    )


class ScanResult(BaseModel):
    """Complete output of a RedBot scan."""

    version: str = "0.1.0"
    timestamp: str = Field(
        default_factory=lambda: datetime.now(UTC).isoformat()
    )
    config: RedbotConfig
    attack_plans: list[AttackPlan] = Field(default_factory=list)
    attack_results: list[AttackResult] = Field(default_factory=list)
    captured_traffic: list[CapturedRequest] = Field(default_factory=list)
    violations: list[Violation] = Field(default_factory=list)
    summary: ScanSummary = Field(default_factory=ScanSummary)
