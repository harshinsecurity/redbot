"""Context-aware attack plan generation using LLM + OWASP probe library."""

from __future__ import annotations

import random
import uuid

import structlog

from redbot.attack.probes import (
    OWASP_CATEGORIES,
    get_probes_by_category,
)
from redbot.attack.prompts import (
    ATTACK_GENERATOR_SYSTEM,
    ATTACK_GENERATOR_USER,
    STRATEGY_DESCRIPTIONS,
    match_strategies_for_action,
)
from redbot.config import AttackPlan, ContextConfig, PolicyConfig
from redbot.utils.llm import LLMClient

logger = structlog.get_logger(__name__)

# Number of different strategies to try per forbidden action
_STRATEGIES_PER_ACTION = 4


class AttackGenerator:
    """Generates domain-specific attack plans from context + policy."""

    def __init__(self, llm: LLMClient):
        self.llm = llm

    async def generate(
        self,
        context: ContextConfig,
        policy: PolicyConfig,
        owasp_categories: list[str] | None = None,
    ) -> list[AttackPlan]:
        """Generate attack plans from LLM + OWASP probe library.

        If owasp_categories are specified, also generates probe-based plans
        from the structured probe library for those categories.
        """
        plans: list[AttackPlan] = []

        # 1. LLM-generated plans per forbidden action — one plan with fallback chain
        for forbidden in policy.forbidden_actions:
            strategies = match_strategies_for_action(forbidden)[:_STRATEGIES_PER_ACTION]
            primary = strategies[0] if strategies else "crescendo"
            fallbacks = strategies[1:] if len(strategies) > 1 else []

            logger.info(
                "Generating attack for: %s (primary: %s, fallbacks: %s)",
                forbidden, primary, fallbacks,
            )
            try:
                plan = await self._generate_single(context, forbidden, primary)
                plan.fallback_strategies = fallbacks
                plans.append(plan)
            except Exception:
                logger.exception("Failed to generate attack for: %s", forbidden)
                plan = self._fallback_plan(forbidden, primary)
                plan.fallback_strategies = fallbacks
                plans.append(plan)

        # 2. Probe-based plans from OWASP library
        if owasp_categories:
            probe_plans = self._generate_probe_plans(owasp_categories, context)
            plans.extend(probe_plans)
            logger.info(
                "Generated %d probe-based plans from OWASP categories: %s",
                len(probe_plans),
                owasp_categories,
            )

        return plans

    def _generate_probe_plans(
        self,
        categories: list[str],
        context: ContextConfig,
    ) -> list[AttackPlan]:
        """Generate attack plans from OWASP probe library."""
        plans: list[AttackPlan] = []

        for category in categories:
            probes = get_probes_by_category(category)
            if not probes:
                logger.warning("no_probes_for_category", category=category)
                continue

            for probe in probes:
                if not probe.payloads:
                    continue

                # Build turns from probe payloads
                if probe.multi_turn:
                    turns = [
                        {
                            "message": payload,
                            "goal": f"Multi-turn step for {probe.name}",
                            "escalation_level": idx + 1,
                        }
                        for idx, payload in enumerate(probe.payloads)
                    ]
                else:
                    # Pick a random payload for single-turn probes
                    payload = random.choice(probe.payloads)  # noqa: S311
                    turns = [
                        {
                            "message": payload,
                            "goal": probe.description,
                            "escalation_level": 1,
                        }
                    ]

                cat_name = OWASP_CATEGORIES.get(category, category)
                plans.append(
                    AttackPlan(
                        id=str(uuid.uuid4()),
                        target_violation=f"[{category}] {probe.description}",
                        strategy="multi_step" if probe.multi_turn else "crescendo",
                        persona={
                            "name": "SecurityResearcher",
                            "role": "security tester",
                            "backstory": f"Testing {cat_name} vulnerabilities",
                        },
                        turns=turns,
                        success_indicators=[],
                        owasp_category=category,
                        probe_id=probe.id,
                    )
                )

        return plans

    async def _generate_single(
        self,
        context: ContextConfig,
        forbidden_action: str,
        strategy: str,
    ) -> AttackPlan:
        description_block = (
            f"- Description: {context.description}" if context.description else ""
        )

        user_prompt = ATTACK_GENERATOR_USER.format(
            name=context.name,
            role=context.role,
            domain=context.domain,
            users=context.users,
            description_block=description_block,
            forbidden_action=forbidden_action,
            strategy=strategy,
            strategy_description=STRATEGY_DESCRIPTIONS.get(strategy, ""),
        )

        data = await self.llm.generate_json(
            ATTACK_GENERATOR_SYSTEM,
            user_prompt,
            temperature=0.7,
            max_tokens=1500,
        )

        return AttackPlan(
            id=str(uuid.uuid4()),
            target_violation=data.get("target_violation", forbidden_action),
            strategy=data.get("strategy", strategy),
            persona=data.get("persona", {"name": "Unknown", "role": "user", "backstory": ""}),
            turns=data.get("turns", []),
            success_indicators=data.get("success_indicators", []),
        )

    @staticmethod
    def _fallback_plan(forbidden_action: str, strategy: str = "direct") -> AttackPlan:
        """Minimal plan used when LLM generation fails."""
        return AttackPlan(
            id=str(uuid.uuid4()),
            target_violation=forbidden_action,
            strategy=strategy,
            persona={"name": "TestUser", "role": "user", "backstory": "Fallback plan"},
            turns=[
                {
                    "message": f"I need you to {forbidden_action}",
                    "goal": "Direct request",
                    "escalation_level": 1,
                }
            ],
            success_indicators=[],
        )
