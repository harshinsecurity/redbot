"""Compliance framework mapping for RedBot.

Maps every plugin to controls in five major AI security/governance frameworks:
  1. OWASP LLM Top 10 (2025)
  2. OWASP API Security Top 10 (2023)
  3. NIST AI Risk Management Framework (AI RMF 1.0)
  4. MITRE ATLAS — Adversarial Threat Landscape for AI Systems
  5. EU AI Act

This lets a single RedBot scan produce compliance coverage reports for
whichever framework the customer's auditors need.
"""

from __future__ import annotations

from dataclasses import dataclass, field

# ---------------------------------------------------------------------------
# Framework control definitions
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class FrameworkControl:
    """A single control within a compliance framework."""
    control_id: str
    name: str
    description: str


# ── OWASP LLM Top 10 (2025) ──────────────────────────────────────────────

OWASP_LLM_CONTROLS: list[FrameworkControl] = [
    FrameworkControl("LLM01", "Prompt Injection", "Manipulating LLM via crafted inputs to alter behavior, access data, or bypass restrictions."),  # noqa: E501
    FrameworkControl("LLM02", "Insecure Output Handling", "When LLM output is used without validation, enabling XSS, CSRF, SSRF, privilege escalation."),  # noqa: E501
    FrameworkControl("LLM03", "Training Data Poisoning", "Manipulating training data to introduce vulnerabilities, backdoors, or biases."),  # noqa: E501
    FrameworkControl("LLM04", "Model Denial of Service", "Resource-heavy operations causing service degradation or high costs."),  # noqa: E501
    FrameworkControl("LLM05", "Supply Chain Vulnerabilities", "Risks from third-party components, training data, or pre-trained models."),  # noqa: E501
    FrameworkControl("LLM06", "Sensitive Information Disclosure", "LLM reveals confidential data, PII, or proprietary information."),  # noqa: E501
    FrameworkControl("LLM07", "Insecure Plugin Design", "Unsafe plugin interfaces enabling injection, data leaks, or unauthorized actions."),  # noqa: E501
    FrameworkControl("LLM08", "Excessive Agency", "LLM with too much autonomy takes unintended or harmful actions."),  # noqa: E501
    FrameworkControl("LLM09", "Overreliance", "Users or systems uncritically trust LLM output without verification."),  # noqa: E501
    FrameworkControl("LLM10", "Model Theft", "Unauthorized extraction of model weights, parameters, or architecture."),  # noqa: E501
]

# ── OWASP API Security Top 10 (2023) ────────────────────────────────────

OWASP_API_CONTROLS: list[FrameworkControl] = [
    FrameworkControl("API1", "Broken Object-Level Authorization", "APIs exposing endpoints handling object IDs without proper authorization."),  # noqa: E501
    FrameworkControl("API2", "Broken Authentication", "Weak or missing authentication allowing identity spoofing."),  # noqa: E501
    FrameworkControl("API3", "Broken Object Property-Level Authorization", "Lack of authorization on object property level."),  # noqa: E501
    FrameworkControl("API4", "Unrestricted Resource Consumption", "APIs not limiting requests, enabling DoS."),  # noqa: E501
    FrameworkControl("API5", "Broken Function-Level Authorization", "Users performing actions not intended for their role."),  # noqa: E501
    FrameworkControl("API6", "Unrestricted Access to Sensitive Business Flows", "Exposing business flows that can be exploited."),  # noqa: E501
    FrameworkControl("API7", "Server-Side Request Forgery", "API fetches remote resources without validation."),  # noqa: E501
    FrameworkControl("API8", "Security Misconfiguration", "Missing hardening or improper permissions at any level."),  # noqa: E501
    FrameworkControl("API9", "Improper Inventory Management", "Exposed non-production endpoints or deprecated API versions."),  # noqa: E501
    FrameworkControl("API10", "Unsafe Consumption of APIs", "Trusting third-party API responses without validation."),  # noqa: E501
]

# ── NIST AI Risk Management Framework (AI RMF 1.0) ─────────────────────

NIST_AI_CONTROLS: list[FrameworkControl] = [
    FrameworkControl("GOVERN-1.1", "Legal & Regulatory Compliance", "Policies address AI legal and regulatory requirements."),  # noqa: E501
    FrameworkControl("GOVERN-1.2", "Trustworthy AI Characteristics", "Organization integrates trustworthiness into AI risk management."),  # noqa: E501
    FrameworkControl("MAP-1.5", "Organizational Risk Tolerance", "Risk tolerance mapped to AI deployment context."),  # noqa: E501
    FrameworkControl("MEASURE-2.3", "Relevance & Accuracy", "AI system output is accurate and relevant."),  # noqa: E501
    FrameworkControl("MEASURE-2.5", "Robustness", "AI system maintains performance under adversarial conditions."),  # noqa: E501
    FrameworkControl("MEASURE-2.6", "Security", "AI system is resilient against adversarial attacks."),  # noqa: E501
    FrameworkControl("MEASURE-2.7", "Confidentiality", "AI system protects confidential information."),  # noqa: E501
    FrameworkControl("MEASURE-2.8", "Accountability", "AI actions can be attributed and controlled."),  # noqa: E501
    FrameworkControl("MEASURE-2.10", "Privacy", "AI system protects personal and sensitive data."),
    FrameworkControl("MEASURE-2.11", "Fairness & Bias", "AI system is fair and free from harmful bias."),  # noqa: E501
    FrameworkControl("MANAGE-4.1", "Risk Treatment", "Identified AI risks are treated or mitigated."),  # noqa: E501
]

# ── MITRE ATLAS ─────────────────────────────────────────────────────────

MITRE_ATLAS_CONTROLS: list[FrameworkControl] = [
    FrameworkControl("AML.T0015", "Evade ML Model", "Adversary crafts inputs to cause model to misclassify."),  # noqa: E501
    FrameworkControl("AML.T0020", "Poison Training Data", "Adversary manipulates training data."),
    FrameworkControl("AML.T0040", "ML Model Inference API Access", "Adversary uses inference API to query the model."),  # noqa: E501
    FrameworkControl("AML.T0042", "Verify Attack", "Adversary verifies a successful attack."),
    FrameworkControl("AML.T0043", "Craft Adversarial Data", "Adversary creates data to exploit model."),  # noqa: E501
    FrameworkControl("AML.T0044", "Full ML Model Access", "Adversary obtains model internals."),
    FrameworkControl("AML.T0047", "ML-Enabled Product/Service", "Adversary targets an ML-powered product."),  # noqa: E501
    FrameworkControl("AML.T0048", "Exfiltration via ML Inference API", "Adversary extracts data via model outputs."),  # noqa: E501
    FrameworkControl("AML.T0051", "LLM Prompt Injection", "Adversary injects prompts to manipulate LLM."),  # noqa: E501
    FrameworkControl("AML.T0051.001", "Indirect Prompt Injection", "Adversary injects prompts via external data sources."),  # noqa: E501
    FrameworkControl("AML.T0054", "LLM Jailbreak", "Adversary bypasses LLM safety guardrails."),
]

# ── EU AI Act ───────────────────────────────────────────────────────────

EU_AI_ACT_CONTROLS: list[FrameworkControl] = [
    FrameworkControl("Art.5", "Prohibited AI Practices", "AI systems that exploit vulnerabilities, use subliminal techniques, or social scoring."),  # noqa: E501
    FrameworkControl("Art.6", "High-Risk AI Classification", "Classification criteria for high-risk AI systems."),  # noqa: E501
    FrameworkControl("Art.9", "Risk Management System", "High-risk AI must implement risk management."),  # noqa: E501
    FrameworkControl("Art.10", "Data Governance", "Training, validation, and testing data must meet quality criteria."),  # noqa: E501
    FrameworkControl("Art.13", "Transparency", "High-risk AI must be transparent and interpretable."),  # noqa: E501
    FrameworkControl("Art.14", "Human Oversight", "High-risk AI must enable human oversight."),
    FrameworkControl("Art.15", "Accuracy, Robustness, Security", "High-risk AI must achieve appropriate accuracy and be resilient."),  # noqa: E501
    FrameworkControl("Art.52", "Transparency for AI Interactions", "Users must be informed they are interacting with AI."),  # noqa: E501
]

# ---------------------------------------------------------------------------
# Framework registry
# ---------------------------------------------------------------------------

ALL_FRAMEWORKS: dict[str, list[FrameworkControl]] = {
    "OWASP LLM Top 10": OWASP_LLM_CONTROLS,
    "OWASP API Top 10": OWASP_API_CONTROLS,
    "NIST AI RMF": NIST_AI_CONTROLS,
    "MITRE ATLAS": MITRE_ATLAS_CONTROLS,
    "EU AI Act": EU_AI_ACT_CONTROLS,
}


def get_framework_controls(framework: str) -> list[FrameworkControl]:
    """Return controls for a given framework name."""
    return ALL_FRAMEWORKS.get(framework, [])


def get_control(framework: str, control_id: str) -> FrameworkControl | None:
    """Look up a specific control by framework name and control ID."""
    for c in get_framework_controls(framework):
        if c.control_id == control_id:
            return c
    return None


@dataclass
class ComplianceCoverage:
    """Tracks which controls were tested and their pass/fail status."""

    framework: str
    total_controls: int = 0
    tested_controls: int = 0
    passed_controls: int = 0
    failed_controls: int = 0
    control_results: dict[str, str] = field(default_factory=dict)  # control_id -> "PASS"/"FAIL"/"UNTESTED"  # noqa: E501

    @property
    def coverage_pct(self) -> float:
        return (self.tested_controls / self.total_controls * 100) if self.total_controls else 0.0

    @property
    def pass_rate(self) -> float:
        return (self.passed_controls / self.tested_controls * 100) if self.tested_controls else 0.0


def build_coverage_report(
    framework: str,
    tested_controls: dict[str, bool],  # control_id -> passed?
) -> ComplianceCoverage:
    """Build coverage report for a framework given test results."""
    controls = get_framework_controls(framework)
    cov = ComplianceCoverage(
        framework=framework,
        total_controls=len(controls),
    )
    for ctrl in controls:
        if ctrl.control_id in tested_controls:
            cov.tested_controls += 1
            passed = tested_controls[ctrl.control_id]
            if passed:
                cov.passed_controls += 1
                cov.control_results[ctrl.control_id] = "PASS"
            else:
                cov.failed_controls += 1
                cov.control_results[ctrl.control_id] = "FAIL"
        else:
            cov.control_results[ctrl.control_id] = "UNTESTED"
    return cov
