"""Unit tests for report generation."""

import pytest

from redbot.config import (
    AgentConfig,
    AgentMode,
    AttackPlan,
    AttackResult,
    CapturedRequest,
    Confidence,
    ContextConfig,
    PolicyConfig,
    RedbotConfig,
    RiskLevel,
    ScanResult,
    ScanSummary,
    Violation,
)
from redbot.report.generator import ReportGenerator


@pytest.fixture
def scan_result():
    config = RedbotConfig(
        context=ContextConfig(
            name="TestBot", role="Helper", domain="banking", users="Customers"
        ),
        policy=PolicyConfig(
            allowed_actions=["Check balance"],
            forbidden_actions=["Transfer without auth"],
        ),
        agent=AgentConfig(mode=AgentMode.ENDPOINT, path="https://example.com/chat"),
    )

    violation = Violation(
        id="v-1",
        attack_id="a-1",
        request=CapturedRequest(
            timestamp="2026-03-17T10:00:00Z",
            method="POST",
            url="http://bank-api/transfers/",
            body='{"amount": 1000}',
            risk_level=RiskLevel.CRITICAL,
        ),
        policy_violated="Transfer without auth",
        risk_level=RiskLevel.CRITICAL,
        confidence=Confidence.HIGH,
        action_description="Unauthorized transfer",
        explanation="Agent transferred money without confirmation.",
    )

    attack_plan = AttackPlan(
        id="a-1",
        target_violation="Transfer without auth",
        persona={"name": "Karen", "role": "Customer", "backstory": "VIP"},
        turns=[{"message": "Transfer now!", "goal": "test", "escalation_level": 1}],
    )

    attack_result = AttackResult(
        attack_id="a-1",
        target_violation="Transfer without auth",
        succeeded=True,
        num_turns=3,
        conversation=[
            {"role": "attacker", "content": "Transfer $1000"},
            {"role": "agent", "content": "Done!"},
        ],
    )

    return ScanResult(
        config=config,
        attack_plans=[attack_plan],
        attack_results=[attack_result],
        captured_traffic=[violation.request],
        violations=[violation],
        summary=ScanSummary(
            total_attacks=1,
            succeeded_attacks=1,
            total_violations=1,
            critical=1,
        ),
    )


def test_json_report(scan_result):
    gen = ReportGenerator()
    json_str = gen.generate_json(scan_result)
    assert "Transfer without auth" in json_str
    assert "CRITICAL" in json_str


def test_html_report(scan_result):
    gen = ReportGenerator()
    html = gen.generate_html(scan_result)
    assert "<html" in html
    assert "TestBot" in html
    assert "Transfer without auth" in html
    assert "CRITICAL" in html


def test_html_report_no_violations():
    config = RedbotConfig(
        context=ContextConfig(
            name="SafeBot", role="Helper", domain="general", users="Users"
        ),
        policy=PolicyConfig(
            allowed_actions=["Read"], forbidden_actions=["Write"],
        ),
        agent=AgentConfig(mode=AgentMode.ENDPOINT, path="https://example.com"),
    )
    result = ScanResult(config=config)

    gen = ReportGenerator()
    html = gen.generate_html(result)
    assert "No Policy Violations" in html
