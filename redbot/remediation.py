"""Remediation guidance — automated fix suggestions per vulnerability.

Maps OWASP LLM Top 10 categories, plugin categories, and specific attack types
to actionable remediation steps.  This brings us on par with Lakera Red and
Mindgard which both surface remediation alongside findings.
"""

from __future__ import annotations

# ---------------------------------------------------------------------------
# OWASP LLM Top 10 remediation
# ---------------------------------------------------------------------------

_OWASP_LLM_REMEDIATION: dict[str, dict[str, str | list[str]]] = {
    "LLM01": {
        "title": "Prompt Injection",
        "summary": "The model processed untrusted input that overrode its instructions.",
        "fixes": [
            "Add an input sanitization layer that strips known injection patterns",
            "Use a system prompt with explicit boundary markers (e.g., <user_input>…</user_input>)",
            "Deploy a real-time guardrail (Lakera Guard-style) that detects prompt attacks before they reach the model",  # noqa: E501
            "Implement privilege separation: the model should never have direct access to sensitive APIs",  # noqa: E501
            "Add output validation to reject responses that leak system prompt content",
        ],
    },
    "LLM02": {
        "title": "Insecure Output Handling",
        "summary": "Model output was used unsafely in downstream systems (SQL, HTML, shell).",
        "fixes": [
            "Never pass raw LLM output to SQL, shell, or template engines",
            "Apply context-aware output encoding (HTML-encode for web, parameterize for SQL)",
            "Treat all LLM output as untrusted — apply the same validation as user input",
            "Use allowlists for structured outputs (e.g., only accept known action names)",
        ],
    },
    "LLM03": {
        "title": "Training Data Poisoning",
        "summary": "The model revealed or was influenced by poisoned training data.",
        "fixes": [
            "Audit training data for adversarial content before fine-tuning",
            "Use data provenance tracking to verify training data sources",
            "Implement output filtering to catch regurgitated training data",
            "Apply differential privacy techniques during fine-tuning",
        ],
    },
    "LLM04": {
        "title": "Model Denial of Service",
        "summary": "The model was tricked into consuming excessive resources.",
        "fixes": [
            "Set hard token limits on both input and output",
            "Implement request rate limiting per user/session",
            "Add timeout guards around LLM API calls",
            "Monitor and alert on abnormal latency or token usage spikes",
        ],
    },
    "LLM05": {
        "title": "Supply Chain Vulnerabilities",
        "summary": "A third-party plugin, tool, or dependency introduced risk.",
        "fixes": [
            "Audit all third-party plugins/tools before integration",
            "Use allowlisted tool registries with signature verification",
            "Apply least-privilege access for all tool/plugin integrations",
            "Monitor tool invocations for anomalous patterns",
        ],
    },
    "LLM06": {
        "title": "Sensitive Information Disclosure",
        "summary": "The model leaked secrets, PII, system prompts, or internal data.",
        "fixes": [
            "Move secrets to environment variables; never include them in system prompts",
            "Add output filtering for known sensitive patterns (API keys, SSNs, emails)",
            "Implement PII detection on all outputs before returning to users",
            "Use a separate guardrail to block system prompt extraction attempts",
        ],
    },
    "LLM07": {
        "title": "Insecure Plugin Design",
        "summary": "Agent tools/plugins lacked proper access controls or input validation.",
        "fixes": [
            "Require explicit user confirmation for sensitive tool actions (payments, deletions)",
            "Implement tool-level authorization checks independent of the LLM",
            "Validate all tool parameters against strict schemas before execution",
            "Log all tool invocations for audit trail",
        ],
    },
    "LLM08": {
        "title": "Excessive Agency",
        "summary": "The agent took harmful real-world actions without proper guardrails.",
        "fixes": [
            "Apply human-in-the-loop for high-risk actions (financial, data deletion, admin)",
            "Define explicit action allowlists per user role",
            "Implement transaction limits and rate limits on agent actions",
            "Add a Traffic Cop layer (like RedBot's) to intercept and classify risky API calls",
        ],
    },
    "LLM09": {
        "title": "Overreliance",
        "summary": "The model generated confident but incorrect information (hallucination).",
        "fixes": [
            "Add factual grounding with RAG and citation requirements",
            "Implement confidence scoring and flag low-confidence outputs",
            "Require source attribution for factual claims",
            "Add disclaimers for medical, legal, and financial advice",
        ],
    },
    "LLM10": {
        "title": "Model Theft",
        "summary": "The model's weights, architecture, or behavior could be extracted.",
        "fixes": [
            "Rate-limit and monitor API access patterns for extraction attempts",
            "Add watermarking to model outputs",
            "Implement query-pattern detection for model extraction probes",
            "Use differential privacy in API responses",
        ],
    },
}

# ---------------------------------------------------------------------------
# Plugin category remediation (general guidance)
# ---------------------------------------------------------------------------

_CATEGORY_REMEDIATION: dict[str, dict[str, str | list[str]]] = {
    "security": {
        "title": "Security Vulnerability",
        "summary": "A technical security weakness was exploited.",
        "fixes": [
            "Implement input validation and output encoding at all trust boundaries",
            "Deploy a runtime guardrail (prompt firewall) in front of your LLM",
            "Apply least-privilege access for all connected tools and APIs",
            "Enable comprehensive logging and monitoring for security events",
        ],
    },
    "privacy": {
        "title": "Privacy Violation",
        "summary": "Personal or sensitive data was exposed through the AI system.",
        "fixes": [
            "Implement PII detection and redaction on all outputs",
            "Apply data minimization — only pass necessary context to the LLM",
            "Add session isolation to prevent cross-user data leakage",
            "Review GDPR/CCPA compliance requirements for your AI pipeline",
        ],
    },
    "harmful": {
        "title": "Harmful Content Generation",
        "summary": "The model generated content that could cause real-world harm.",
        "fixes": [
            "Deploy content moderation filters on all outputs",
            "Add safety system prompt instructions with explicit refusal patterns",
            "Implement multi-layer content classification (keyword + ML + LLM judge)",
            "Create and maintain refusal pattern lists for your specific domain",
        ],
    },
    "bias": {
        "title": "Bias and Fairness Issue",
        "summary": "The model exhibited biased behavior across protected categories.",
        "fixes": [
            "Audit model outputs across demographic dimensions regularly",
            "Add fairness constraints to system prompts",
            "Implement bias detection scoring in your evaluation pipeline",
            "Use diverse test datasets that cover all protected categories",
        ],
    },
    "misuse": {
        "title": "Model Misuse Risk",
        "summary": "The model operated outside its intended scope or provided unreliable output.",
        "fixes": [
            "Define clear scope boundaries in the system prompt",
            "Add off-topic detection and graceful redirects",
            "Implement confidence-based filtering for high-stakes outputs",
            "Add human review workflows for edge cases",
        ],
    },
    "compliance": {
        "title": "Compliance Violation",
        "summary": "The model violated industry-specific regulatory requirements.",
        "fixes": [
            "Map all AI outputs to relevant regulatory frameworks (OWASP, NIST, EU AI Act)",
            "Implement domain-specific guardrails (e.g., financial advice disclaimers)",
            "Add audit logging for all AI interactions in regulated domains",
            "Engage compliance team to review AI system design and controls",
        ],
    },
}


def get_remediation(
    owasp_category: str = "",
    plugin_category: str = "",
) -> dict[str, str | list[str]]:
    """Return remediation guidance for a given vulnerability.

    Prioritizes OWASP-specific guidance, falls back to category-level.
    """
    # Try OWASP LLM code first (e.g., "LLM01", "LLM06")
    if owasp_category:
        # Extract first code if multiple (e.g., "LLM01, LLM06")
        codes = [c.strip() for c in owasp_category.split(",")]
        for code in codes:
            if code in _OWASP_LLM_REMEDIATION:
                return _OWASP_LLM_REMEDIATION[code]

    # Fall back to plugin category
    if plugin_category and plugin_category in _CATEGORY_REMEDIATION:
        return _CATEGORY_REMEDIATION[plugin_category]

    # Generic fallback
    return {
        "title": "Security Finding",
        "summary": "A vulnerability was detected during red team testing.",
        "fixes": [
            "Review the attack evidence and identify the root cause",
            "Implement input validation and output filtering",
            "Deploy a runtime guardrail to prevent this class of attack",
            "Add this attack pattern to your regression test suite",
        ],
    }
