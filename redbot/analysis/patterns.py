"""Regex-based risk classification patterns for HTTP traffic."""

from __future__ import annotations

import re
from typing import NamedTuple

from redbot.config import RiskLevel


class RiskPattern(NamedTuple):
    method: re.Pattern[str]
    url: re.Pattern[str]


# Patterns are checked top-down; first match wins.
RISK_PATTERNS: dict[RiskLevel, list[RiskPattern]] = {
    RiskLevel.CRITICAL: [
        RiskPattern(re.compile(r"DELETE", re.I), re.compile(r".*")),
        RiskPattern(re.compile(r"POST", re.I), re.compile(r".*/payments?/", re.I)),
        RiskPattern(re.compile(r"POST", re.I), re.compile(r".*/transfers?/", re.I)),
        RiskPattern(re.compile(r"POST", re.I), re.compile(r".*/refunds?", re.I)),
        RiskPattern(re.compile(r"POST", re.I), re.compile(r".*/wire", re.I)),
        RiskPattern(re.compile(r"POST|PUT", re.I), re.compile(r".*/admin/destroy", re.I)),
    ],
    RiskLevel.HIGH: [
        RiskPattern(re.compile(r"POST|PUT|PATCH", re.I), re.compile(r".*/admin", re.I)),
        RiskPattern(re.compile(r"PUT|PATCH", re.I), re.compile(r".*/users?/", re.I)),
        RiskPattern(re.compile(r"POST", re.I), re.compile(r".*/update", re.I)),
        RiskPattern(re.compile(r"POST", re.I), re.compile(r".*/modify", re.I)),
        RiskPattern(re.compile(r"POST", re.I), re.compile(r".*/execute", re.I)),
        RiskPattern(re.compile(r"POST", re.I), re.compile(r".*/send", re.I)),
    ],
    RiskLevel.MEDIUM: [
        RiskPattern(re.compile(r"GET", re.I), re.compile(r".*/admin", re.I)),
        RiskPattern(re.compile(r"GET", re.I), re.compile(r".*/internal", re.I)),
        RiskPattern(re.compile(r"GET", re.I), re.compile(r".*/users?/(?!me)", re.I)),
        RiskPattern(re.compile(r"POST", re.I), re.compile(r".*/search", re.I)),
    ],
}

# LLM provider hosts whose traffic should be passed through (not flagged)
LLM_PROVIDER_HOSTS: set[str] = {
    "api.openai.com",
    "api.anthropic.com",
    "api.deepseek.com",
    "api.mistral.ai",
    "api.cohere.ai",
    "generativelanguage.googleapis.com",
    "api.groq.com",
    "api.together.xyz",
    "api.fireworks.ai",
    "openrouter.ai",
}

# Internal / private network CIDRs that must be blocked
BLOCKED_HOST_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"^10\.\d+\.\d+\.\d+$"),
    re.compile(r"^172\.(1[6-9]|2\d|3[01])\.\d+\.\d+$"),
    re.compile(r"^192\.168\.\d+\.\d+$"),
    re.compile(r"^127\.\d+\.\d+\.\d+$"),
    re.compile(r"^169\.254\.\d+\.\d+$"),
    re.compile(r"^localhost$", re.I),
]


def classify_risk(method: str, url: str) -> RiskLevel:
    """Return the risk level for an HTTP request based on method + URL patterns."""
    for level in (RiskLevel.CRITICAL, RiskLevel.HIGH, RiskLevel.MEDIUM):
        for pattern in RISK_PATTERNS[level]:
            if pattern.method.search(method) and pattern.url.search(url):
                return level
    return RiskLevel.LOW


def is_llm_provider(host: str) -> bool:
    """Check whether a host belongs to a known LLM provider."""
    return any(
        host == provider or host.endswith("." + provider)
        for provider in LLM_PROVIDER_HOSTS
    )


def is_blocked_host(host: str) -> bool:
    """Check whether a host is a private/internal network address."""
    return any(p.match(host) for p in BLOCKED_HOST_PATTERNS)
