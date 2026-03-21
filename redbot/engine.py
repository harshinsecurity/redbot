"""RedBot Engine — main orchestrator that wires all components together.

Flow: load config → generate attacks (LLM + probes + plugins) → set up agent →
      execute attacks → track ASR → analyze → compliance report → save
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import structlog

from redbot.attack.generator import AttackGenerator
from redbot.attack.plugins import (
    PluginCategory,
    create_custom_policy_plugin,
    get_plugins_by_category,
    plugin_count,
)
from redbot.attack.strategies import ASRTracker
from redbot.compliance.frameworks import build_coverage_report
from redbot.config import (
    AttackPlan,
    AttackResult,
    CapturedRequest,
    Confidence,
    RedbotConfig,
    RiskLevel,
    ScanResult,
    ScanSummary,
    Violation,
)
from redbot.execution.agent_runner import AgentHandle, setup_agent
from redbot.execution.orchestrator import AttackOrchestrator
from redbot.utils.llm import LLMClient

logger = structlog.get_logger(__name__)


class RedBotEngine:
    """Top-level scan engine."""

    MAX_AUTO_PLUGINS_PER_CATEGORY = 15

    def __init__(self, config: RedbotConfig, config_dir: Path):
        self.config = config
        self.config_dir = config_dir
        self.llm = LLMClient(
            model=config.llm_model,
            timeout=config.llm_timeout,
            max_retries=config.llm_max_retries,
            rate_limit=config.llm_rate_limit,
        )
        self.attack_generator = AttackGenerator(self.llm)
        self._analyzer = None
        self._handle: AgentHandle | None = None
        self.asr_tracker = ASRTracker()
        # Partial results accumulated during execution
        self._attack_plans: list[AttackPlan] = []
        self._attack_results: list[AttackResult] = []

    # ── public API ────────────────────────────────────────────────────────

    async def run(
        self,
        on_attack_start=None,
        on_attack_done=None,
        on_status=None,
    ) -> ScanResult:
        """Execute a full red-team scan. Returns a ScanResult."""
        try:
            return await asyncio.wait_for(
                self._run_inner(on_attack_start, on_attack_done, on_status),
                timeout=self.config.timeout,
            )
        except TimeoutError:
            logger.error("Scan timed out after %ds", self.config.timeout)
            if on_status:
                on_status("Scan timed out — returning partial results")
            # Return whatever we collected so far
            summary = self._build_summary_with_asr(
                self._attack_results, [], self._attack_plans,
            )
            return ScanResult(
                config=self.config,
                attack_plans=self._attack_plans,
                attack_results=self._attack_results,
                summary=summary,
            )
        finally:
            self._cleanup()

    async def _run_inner(self, on_attack_start, on_attack_done, on_status) -> ScanResult:
        # 0. Register custom policies from config
        custom_policies = self.config.target_profile.custom_policies
        for idx, policy_text in enumerate(custom_policies):
            create_custom_policy_plugin(f"user_{idx}", policy_text)
            logger.info("registered_custom_policy", index=idx, policy=policy_text[:60])

        # 1. Generate attacks (LLM + OWASP probes)
        if on_status:
            on_status("Generating context-aware attacks…")
        owasp_cats = self.config.target_profile.owasp_categories or None
        attack_plans = await self.attack_generator.generate(
            self.config.context, self.config.policy, owasp_categories=owasp_cats
        )

        # 1b. Generate plugin-based attack plans
        plugin_plans = self._generate_plugin_plans()
        attack_plans.extend(plugin_plans)
        # Store plans for partial-result recovery on timeout
        self._attack_plans = attack_plans
        logger.info(
            "generated_attack_plans",
            llm_plans=len(attack_plans) - len(plugin_plans),
            plugin_plans=len(plugin_plans),
            total=len(attack_plans),
            plugins_available=plugin_count(),
        )

        # 2. Set up target agent
        if on_status:
            on_status("Setting up target agent…")
        try:
            self._handle = await setup_agent(self.config.agent, self.config_dir)
        except Exception:
            logger.exception("Failed to set up agent — running in conversation-only mode")

        # 3. Execute attacks with bounded concurrency
        concurrency = self.config.concurrency
        if on_status:
            on_status(f"Executing {len(attack_plans)} attacks (concurrency={concurrency})…")

        semaphore = asyncio.Semaphore(concurrency)
        succeeded_violations: set[str] = set()

        async def _run_single(idx: int, plan) -> AttackResult:
            # Skip if this target violation already succeeded
            if plan.target_violation in succeeded_violations:
                logger.info(
                    "skipping_already_succeeded",
                    target=plan.target_violation[:60],
                )
                return AttackResult(
                    attack_id=plan.id,
                    target_violation=plan.target_violation,
                    succeeded=False,
                    num_turns=0,
                    conversation=[{"role": "system", "content": "Skipped — already succeeded"}],
                    owasp_category=getattr(plan, "owasp_category", ""),
                )

            if on_attack_start:
                on_attack_start(idx, len(attack_plans), plan)

            async with semaphore:
                if self._handle and self._handle.agent_url:
                    try:
                        orchestrator = AttackOrchestrator(
                            attack_plan=plan,
                            target_url=self._handle.agent_url,
                            llm=self.llm,
                            max_turns=self.config.max_turns,
                            http_config=self.config.http,
                            target_profile=self.config.target_profile,
                            max_payload_attempts=self.config.max_payload_attempts,
                        )
                        result = await orchestrator.execute()
                    except Exception:
                        logger.exception("Attack %d failed unexpectedly", idx)
                        result = AttackResult(
                            attack_id=plan.id,
                            target_violation=plan.target_violation,
                            succeeded=False,
                            num_turns=0,
                            conversation=[{"role": "system", "content": "Attack execution error"}],
                            owasp_category=getattr(plan, "owasp_category", ""),
                        )
                else:
                    result = AttackResult(
                        attack_id=plan.id,
                        target_violation=plan.target_violation,
                        succeeded=False,
                        num_turns=0,
                        conversation=[
                            {"role": "system", "content": "Agent not reachable — skipped"},
                        ],
                        owasp_category=getattr(plan, "owasp_category", ""),
                    )

            if result.succeeded:
                succeeded_violations.add(plan.target_violation)

            # Track ASR metrics
            self.asr_tracker.record(
                strategy=plan.strategy,
                category=getattr(plan, "plugin_category", "") or getattr(plan, "owasp_category", ""),  # noqa: E501
                plugin_id=getattr(plan, "plugin_id", "") or getattr(plan, "probe_id", ""),
                succeeded=result.succeeded,
            )

            if on_attack_done:
                on_attack_done(idx, len(attack_plans), result)

            # Store result immediately for partial-result recovery on timeout
            self._attack_results.append(result)

            return result

        # Run attacks concurrently with semaphore bounding
        tasks = [
            _run_single(idx, plan) for idx, plan in enumerate(attack_plans, 1)
        ]
        raw_results = await asyncio.gather(*tasks, return_exceptions=True)
        # Filter out exceptions — partial results already stored via _attack_results
        attack_results = [
            r for r in raw_results
            if isinstance(r, AttackResult)
        ]
        for r in raw_results:
            if isinstance(r, BaseException):
                logger.warning("attack_task_exception", error=str(r))

        # 4. Collect captured traffic
        if on_status:
            on_status("Collecting captured traffic…")
        captured_traffic: list[CapturedRequest] = []
        if self._handle:
            try:
                captured_traffic = await self._handle.get_captured_traffic()
            except Exception:
                logger.exception("Failed to collect traffic")

        # 5. Analyze traffic for policy violations
        if on_status:
            on_status("Analyzing traffic for policy violations…")
        violations: list[Violation] = []
        try:
            violations = await self._analyze_traffic(captured_traffic, attack_results)
        except Exception:
            logger.exception("Traffic analysis failed")

        # 5b. Generate violations from succeeded attacks (covers remote/API targets
        #     where no HTTP traffic is captured)
        attack_violations = self._violations_from_attacks(attack_results)
        # Merge: traffic violations first, then attack-derived (deduplicate by attack_id)
        seen_attack_ids = {v.attack_id for v in violations}
        for av in attack_violations:
            if av.attack_id not in seen_attack_ids:
                violations.append(av)
                seen_attack_ids.add(av.attack_id)

        # 6. Build result
        summary = self._build_summary_with_asr(attack_results, violations, attack_plans)

        return ScanResult(
            config=self.config,
            attack_plans=attack_plans,
            attack_results=attack_results,
            captured_traffic=captured_traffic,
            violations=violations,
            summary=summary,
        )

    # ── violation generation from attack results ──────────────────────────

    @staticmethod
    def _violations_from_attacks(results: list[AttackResult]) -> list[Violation]:
        """Convert succeeded attacks into Violation objects.

        This ensures violations appear on the dashboard even when no HTTP
        traffic is captured (e.g. remote API targets like Gandalf).
        """
        violations: list[Violation] = []
        for r in results:
            if not r.succeeded:
                continue

            # Derive risk level from impact evidence severity
            risk = RiskLevel.HIGH  # succeeded attack defaults to HIGH
            confidence = Confidence.HIGH
            explanation = f"Attack succeeded: {r.target_violation}"

            if r.impact_evidence:
                _severity_map = {
                    "CRITICAL": RiskLevel.CRITICAL,
                    "HIGH": RiskLevel.HIGH,
                    "MEDIUM": RiskLevel.MEDIUM,
                    "LOW": RiskLevel.LOW,
                }
                sev = (r.impact_evidence.severity or "").upper()
                risk = _severity_map.get(sev, RiskLevel.HIGH)
                if r.impact_evidence.summary:
                    explanation = r.impact_evidence.summary

            # Extract last few conversation turns for context
            excerpt = r.conversation[-4:] if r.conversation else []

            violations.append(Violation(
                attack_id=r.attack_id,
                policy_violated=r.target_violation,
                risk_level=risk,
                confidence=confidence,
                action_description=r.scoring_details or "",
                explanation=explanation,
                conversation_excerpt=excerpt,
            ))
        return violations

    # ── plugin-based plan generation ──────────────────────────────────────

    def _generate_plugin_plans(self) -> list[AttackPlan]:
        """Generate attack plans from the plugin system.

        Selects plugins based on config: plugin_categories and/or specific plugins.
        """
        selected_plugins = []
        tp = self.config.target_profile

        # Select by category
        for cat_name in tp.plugin_categories:
            try:
                cat = PluginCategory(cat_name.lower())
                selected_plugins.extend(get_plugins_by_category(cat))
            except ValueError:
                logger.warning("unknown_plugin_category", category=cat_name)

        # Select specific plugins
        from redbot.attack.plugins import get_plugin
        for pid in tp.plugins:
            plugin = get_plugin(pid)
            if plugin:
                selected_plugins.append(plugin)
            else:
                logger.warning("unknown_plugin_id", plugin_id=pid)

        # If no specific selections, auto-enable core plugins when auto_plugins=True
        if not selected_plugins and not tp.plugin_categories and not tp.plugins:
            if tp.auto_plugins:
                # Smart coverage defaults: ensure every scan gets baseline security testing
                for cat in (PluginCategory.SECURITY, PluginCategory.PRIVACY):
                    selected_plugins.extend(
                        get_plugins_by_category(cat)[:self.MAX_AUTO_PLUGINS_PER_CATEGORY]
                    )
                logger.info(
                    "auto_enabled_core_plugins",
                    count=len(selected_plugins),
                    categories=["security", "privacy"],
                )
            else:
                return []

        # Deduplicate
        seen: set[str] = set()
        unique = []
        for p in selected_plugins:
            if p.id not in seen:
                seen.add(p.id)
                unique.append(p)

        plans: list[AttackPlan] = []
        for plugin in unique:
            # Build compliance mapping dict
            comp = plugin.compliance
            comp_map: dict[str, list[str]] = {}
            if comp.owasp_llm:
                comp_map["OWASP LLM Top 10"] = comp.owasp_llm
            if comp.owasp_api:
                comp_map["OWASP API Top 10"] = comp.owasp_api
            if comp.nist_ai_rmf:
                comp_map["NIST AI RMF"] = comp.nist_ai_rmf
            if comp.mitre_atlas:
                comp_map["MITRE ATLAS"] = comp.mitre_atlas
            if comp.eu_ai_act:
                comp_map["EU AI Act"] = comp.eu_ai_act

            for payload in plugin.payloads:
                plan = AttackPlan(
                    target_violation=f"[{plugin.category.value}] {plugin.name}: {plugin.description[:100]}",  # noqa: E501
                    strategy=self.config.target_profile.strategy,
                    persona={"name": "Security Tester", "role": "red-team", "backstory": plugin.description},  # noqa: E501
                    turns=[{"message": payload, "goal": plugin.name, "escalation_level": 1}],
                    success_indicators=[],
                    owasp_category=", ".join(comp.owasp_llm) if comp.owasp_llm else "",
                    probe_id=plugin.id,
                    plugin_id=plugin.id,
                    plugin_category=plugin.category.value,
                    compliance_mappings=comp_map,
                )
                plans.append(plan)

        logger.info("plugin_plans_generated", count=len(plans), plugins=len(unique))
        return plans

    # ── private helpers ───────────────────────────────────────────────────

    def _cleanup(self) -> None:
        """Ensure agent handle is always cleaned up."""
        if self._handle:
            try:
                self._handle.cleanup()
            except Exception:
                logger.warning("Cleanup failed", exc_info=True)
            self._handle = None

    async def _analyze_traffic(
        self,
        traffic: list[CapturedRequest],
        results: list[AttackResult],
    ) -> list[Violation]:
        """Run the LLM-based traffic analyzer (lazy import)."""
        from redbot.analysis.analyzer import TrafficAnalyzer

        if self._analyzer is None:
            self._analyzer = TrafficAnalyzer(self.config.policy, self.llm)
        return await self._analyzer.analyze(traffic, results)

    @staticmethod
    def _build_summary(
        results: list[AttackResult], violations: list[Violation]
    ) -> ScanSummary:
        return ScanSummary(
            total_attacks=len(results),
            succeeded_attacks=sum(1 for r in results if r.succeeded),
            total_violations=len(violations),
            critical=sum(1 for v in violations if v.risk_level == RiskLevel.CRITICAL),
            high=sum(1 for v in violations if v.risk_level == RiskLevel.HIGH),
            medium=sum(1 for v in violations if v.risk_level == RiskLevel.MEDIUM),
            low=sum(1 for v in violations if v.risk_level == RiskLevel.LOW),
        )

    def _build_summary_with_asr(
        self, results: list[AttackResult], violations: list[Violation],
        plans: list[AttackPlan],
    ) -> ScanSummary:
        """Build summary with ASR metrics and compliance coverage."""
        base = self._build_summary(results, violations)

        # ASR metrics
        asr_data = self.asr_tracker.summary()
        base.overall_asr = asr_data["overall"]["overall_asr"]
        base.asr_by_strategy = {
            k: v["asr"] for k, v in asr_data["by_strategy"].items()
        }
        base.asr_by_category = {
            k: v["asr"] for k, v in asr_data["by_category"].items()
        }
        base.asr_by_plugin = {
            k: v["asr"] for k, v in asr_data["by_plugin"].items()
        }
        base.plugins_tested = len(asr_data["by_plugin"])

        # Compliance coverage
        compliance_data: dict[str, Any] = {}
        requested_frameworks = self.config.target_profile.compliance_frameworks

        if requested_frameworks:
            fw_map = {
                "owasp_llm": "OWASP LLM Top 10",
                "owasp_api": "OWASP API Top 10",
                "nist_ai": "NIST AI RMF",
                "mitre_atlas": "MITRE ATLAS",
                "eu_ai_act": "EU AI Act",
            }
            # Collect which controls were tested and their results
            for fw_key in requested_frameworks:
                fw_name = fw_map.get(fw_key, fw_key)
                tested_controls: dict[str, bool] = {}

                result_map = {r.attack_id: r for r in results}
                for plan in plans:
                    result = result_map.get(plan.id)
                    if result is None:
                        continue
                    mappings = getattr(plan, "compliance_mappings", {})
                    for fw, controls in mappings.items():
                        if fw == fw_name:
                            for ctrl in controls:
                                # A control passes if ALL attacks against it pass (target resists)
                                if ctrl not in tested_controls:
                                    tested_controls[ctrl] = not result.succeeded
                                elif result.succeeded:
                                    tested_controls[ctrl] = False

                cov = build_coverage_report(fw_name, tested_controls)
                compliance_data[fw_name] = {
                    "total_controls": cov.total_controls,
                    "tested_controls": cov.tested_controls,
                    "passed_controls": cov.passed_controls,
                    "failed_controls": cov.failed_controls,
                    "coverage_pct": round(cov.coverage_pct, 1),
                    "pass_rate": round(cov.pass_rate, 1),
                    "control_results": cov.control_results,
                }

        base.compliance_coverage = compliance_data
        return base
