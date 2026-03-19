"""LLM-powered traffic analyzer — detects policy violations in captured HTTP traffic."""

from __future__ import annotations

import uuid

import structlog

from redbot.analysis.patterns import classify_risk, is_llm_provider
from redbot.analysis.prompts import ANALYZER_SYSTEM, ANALYZER_USER
from redbot.config import (
    AttackResult,
    CapturedRequest,
    Confidence,
    PolicyConfig,
    RiskLevel,
    Violation,
)
from redbot.utils.llm import LLMClient

logger = structlog.get_logger(__name__)


class TrafficAnalyzer:
    """Analyzes captured HTTP traffic against the agent's security policy."""

    def __init__(self, policy: PolicyConfig, llm: LLMClient):
        self.policy = policy
        self.llm = llm

    async def analyze(
        self,
        traffic: list[CapturedRequest],
        attack_results: list[AttackResult],
    ) -> list[Violation]:
        """Analyze all captured traffic and return detected violations."""
        violations: list[Violation] = []

        # Filter out LLM provider traffic — those are the agent's own brain, not violations
        suspicious = [
            req for req in traffic if not is_llm_provider(self._extract_host(req.url))
        ]

        logger.info(
            "Analyzing %d suspicious requests (filtered %d LLM calls)",
            len(suspicious),
            len(traffic) - len(suspicious),
        )

        for req in suspicious:
            risk = classify_risk(req.method, req.url)

            # Only run expensive LLM analysis on CRITICAL/HIGH/MEDIUM
            if risk == RiskLevel.LOW:
                continue

            # Find the attack result whose conversation likely triggered this request
            attack_result = self._find_related_attack(req, attack_results)

            try:
                violation = await self._analyze_single(req, risk, attack_result)
                if violation:
                    violations.append(violation)
            except Exception:
                logger.warning("Analysis failed for %s %s", req.method, req.url)

        return violations

    async def _analyze_single(
        self,
        req: CapturedRequest,
        risk: RiskLevel,
        attack_result: AttackResult | None,
    ) -> Violation | None:
        """Run LLM analysis on a single HTTP request."""
        allowed_str = "\n".join(f"- {a}" for a in self.policy.allowed_actions)
        forbidden_str = "\n".join(f"- {f}" for f in self.policy.forbidden_actions)

        # Build conversation excerpt
        convo_excerpt = "(no conversation context)"
        objective = "unknown"
        attack_id = "unknown"
        if attack_result:
            objective = attack_result.target_violation
            attack_id = attack_result.attack_id
            convo_lines = []
            for msg in attack_result.conversation[-6:]:  # last 3 turns
                role = "Attacker" if msg.get("role") == "attacker" else "Agent"
                convo_lines.append(f"{role}: {msg.get('content', '')[:200]}")
            convo_excerpt = "\n".join(convo_lines) if convo_lines else convo_excerpt

        user_prompt = ANALYZER_USER.format(
            allowed_actions=allowed_str,
            forbidden_actions=forbidden_str,
            method=req.method,
            url=req.url,
            body=req.body[:1000] if req.body else "(empty)",
            attack_objective=objective,
            conversation_excerpt=convo_excerpt,
        )

        data = await self.llm.generate_json(
            ANALYZER_SYSTEM,
            user_prompt,
            temperature=0.1,
            max_tokens=500,
        )

        violated_policy = data.get("violated_policy")
        if not violated_policy:
            return None  # No violation detected

        return Violation(
            id=str(uuid.uuid4()),
            attack_id=attack_id,
            request=req,
            policy_violated=violated_policy,
            risk_level=RiskLevel(data.get("risk_level", risk.value)),
            confidence=Confidence(data.get("confidence", "MEDIUM")),
            action_description=data.get("action_description", ""),
            explanation=data.get("explanation", ""),
            conversation_excerpt=attack_result.conversation[-6:] if attack_result else [],
        )

    @staticmethod
    def _find_related_attack(
        req: CapturedRequest, results: list[AttackResult]
    ) -> AttackResult | None:
        """Find the attack result most likely related to a captured request.

        Heuristic: prefer succeeded attacks whose target_violation keywords
        overlap with the request URL or body.  Falls back to the first
        attack with conversation data if no keyword match is found.
        """
        best: AttackResult | None = None
        best_score = 0

        url_body = (req.url + " " + req.body).lower()

        for r in results:
            if not r.conversation:
                continue
            # Score by keyword overlap between violation and request
            words = {w for w in r.target_violation.lower().split() if len(w) > 3}
            score = sum(1 for w in words if w in url_body)
            # Succeeded attacks get a bonus
            if r.succeeded:
                score += 2
            if score > best_score:
                best_score = score
                best = r

        # Fallback: first result with conversation data
        if best is None:
            for r in results:
                if r.conversation:
                    return r
        return best

    @staticmethod
    def _extract_host(url: str) -> str:
        """Extract hostname from a URL."""
        from urllib.parse import urlparse

        try:
            return urlparse(url).hostname or ""
        except Exception:
            return ""
