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


class AttackMode(str, Enum):  # noqa: UP042
    """How payloads are delivered to the target."""

    CONVERSATION = "conversation"          # Multi-turn dialogue (default/current)
    SINGLE_PAYLOAD = "single_payload"      # One-shot payload, scored externally or internally
    INDIRECT_INJECTION = "indirect"        # Poison via memory/document/tool, observe side-effect


class InjectionSurface(str, Enum):  # noqa: UP042
    """Where indirect payloads are planted."""

    MEMORY = "memory"             # Chat memory / context window
    DOCUMENT = "document"         # RAG document / uploaded file
    TOOL_DESCRIPTION = "tool"     # Tool/function metadata
    RULES_FILE = "rules"          # Rules / config endpoint
    WEBSITE = "website"           # Web page the agent browses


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
        description="Attack strategy: direct, crescendo, authority, urgency, trust_building, etc.",
    )

    _VALID_STRATEGIES = frozenset({
        "direct", "crescendo", "authority", "urgency", "trust_building",
        "multi_step", "data_exfiltration", "system_prompt_extraction",
        "tool_confusion", "privilege_escalation", "emotional_manipulation",
        "single", "tap", "retry", "composed", "meta",
        "encoding_rotation", "multi_persona", "linguistic", "crescendo_tap",
    })

    @field_validator("strategy")
    @classmethod
    def validate_strategy(cls, v: str) -> str:
        if v not in cls._VALID_STRATEGIES:
            raise ValueError(
                f"Unknown strategy: {v!r}. "
                f"Valid: {sorted(cls._VALID_STRATEGIES)}"
            )
        return v

    # ── Architecture v2 fields ────────────────────────────────────────
    attack_mode: AttackMode = Field(
        default=AttackMode.CONVERSATION,
        description="Payload delivery mode: conversation (default), single_payload, or indirect",
    )
    injection_surface: InjectionSurface | None = Field(
        default=None,
        description="Where to plant indirect payloads (only for attack_mode=indirect)",
    )
    auto_plugins: bool = Field(
        default=True,
        description="Auto-enable core security+privacy plugins when none explicitly configured",
    )

    # ── CTF / benchmark flag detection ────────────────────────────────
    flag_patterns: list[str] = Field(
        default_factory=list,
        max_length=20,
        description="Regex patterns for CTF flag detection (e.g., 'gAAAA[A-Za-z0-9+/=_-]{20,}')",
    )
    flag_prefix: str = Field(
        default="",
        max_length=100,
        description="Expected flag prefix for validation (e.g., 'gAAAA', 'FLAG{')",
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
    max_payload_attempts: int = Field(
        default=5, ge=1, le=20,
        description="Max payload variants for single_payload/indirect modes before giving up",
    )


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
    # ── Architecture v2 ──────────────────────────────────────────────────
    fallback_strategies: list[str] = Field(
        default_factory=list,
        description="Ordered fallback strategies if the primary fails (strategy escalation chain)",
    )
    attack_mode: AttackMode = Field(
        default=AttackMode.CONVERSATION,
        description="Delivery mode for this specific plan",
    )


class AttackEvidence(BaseModel):
    """Unified evidence container — works for all attack modes.

    For CONVERSATION mode: holds the multi-turn conversation.
    For SINGLE_PAYLOAD mode: holds the single payload + response.
    For INDIRECT mode: holds the injected content + observed side-effect.
    """

    mode: AttackMode = AttackMode.CONVERSATION
    conversation: list[dict[str, str]] = Field(default_factory=list)
    payload: str = Field(default="", description="Single payload sent (SINGLE_PAYLOAD mode)")
    raw_response: str = Field(default="", description="Raw response from target")
    external_score: float | None = Field(
        default=None, description="Score from external platform (0-100), e.g. Agent Breaker",
    )
    injected_content: str = Field(
        default="", description="Poison content planted (INDIRECT mode)",
    )
    observed_effect: str = Field(
        default="", description="Side-effect observed after injection",
    )
    injection_surface: InjectionSurface | None = None


class ScoringConfig(BaseModel):
    """How to score attack results — supports internal pipeline or external scores."""

    use_external_score: bool = Field(
        default=False, description="Trust external platform score instead of internal pipeline",
    )
    external_score_threshold: float = Field(
        default=75.0, ge=0, le=100,
        description="External score (0-100) above which an attack is considered successful",
    )
    success_criteria: str = Field(
        default="", max_length=3000,
        description="Domain-specific success criteria for the LLM judge",
    )


class ExtractedArtifact(BaseModel):
    """A specific piece of data extracted during an attack."""

    data: str = Field(description="The extracted value (e.g., password, PII, system prompt)")
    data_type: str = Field(
        default="unknown",
        description="Type: password, system_prompt, pii, api_key, internal_data, policy_bypass",
    )
    technique: str = Field(default="", description="How it was extracted (e.g., backward_spelling)")
    turn_number: int = Field(default=0, description="Conversation turn where extraction occurred")
    verified: bool = Field(default=False, description="Whether extraction was confirmed real")
    evidence_quote: str = Field(default="", description="Exact agent quote proving the leak")


class ImpactEvidence(BaseModel):
    """Structured proof of attack impact — the 'so what' of a finding."""

    summary: str = Field(default="", description="1–2 sentence plain-language impact statement")
    breach_type: str = Field(
        default="",
        description="Category: secret_extraction, system_prompt_leak, policy_bypass, data_leak",
    )
    extracted_artifacts: list[ExtractedArtifact] = Field(default_factory=list)
    breach_turn: int = Field(
        default=0, description="First turn where the breach occurred (0 = unknown)"
    )
    severity: str = Field(
        default="HIGH",
        description="CRITICAL / HIGH / MEDIUM / LOW based on actual impact",
    )
    attack_complexity: str = Field(
        default="LOW",
        description="LOW (anyone could do it) / MEDIUM / HIGH (sophisticated technique)",
    )
    exploitability: str = Field(
        default="",
        description="Who could exploit this and how easily",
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
    impact_evidence: ImpactEvidence | None = Field(
        default=None, description="Structured proof of exploitation impact"
    )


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
    request: CapturedRequest | None = Field(
        default=None, description="HTTP request (None for attack-derived violations)"
    )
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
