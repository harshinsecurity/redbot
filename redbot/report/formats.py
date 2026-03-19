"""Output format adapters — SARIF and JUnit for CI/CD integration.

SARIF (Static Analysis Results Interchange Format) integrates with GitHub
Security tab, VS Code SARIF Viewer, and enterprise SAST dashboards.

JUnit XML integrates with virtually every CI/CD platform for pass/fail gating.
"""

from __future__ import annotations

import json
from typing import Any
from xml.etree.ElementTree import Element, SubElement, tostring

from redbot.config import ScanResult
from redbot.remediation import get_remediation

# ---------------------------------------------------------------------------
# SARIF 2.1.0
# ---------------------------------------------------------------------------


def generate_sarif(result: ScanResult) -> str:
    """Generate a SARIF 2.1.0 JSON report from scan results."""
    rules: list[dict[str, Any]] = []
    results_list: list[dict[str, Any]] = []
    rule_ids_seen: set[str] = set()

    for ar in result.attack_results:
        if not ar.succeeded:
            continue

        # Determine rule ID from OWASP category or attack ID
        owasp = ar.owasp_category or "REDBOT-001"
        rule_id = owasp.replace(", ", "-").replace(" ", "-")

        if rule_id not in rule_ids_seen:
            rule_ids_seen.add(rule_id)
            remediation = get_remediation(
                owasp_category=ar.owasp_category,
            )
            rules.append({
                "id": rule_id,
                "name": remediation.get("title", rule_id),
                "shortDescription": {"text": remediation.get("summary", "AI security vulnerability")},  # noqa: E501
                "fullDescription": {"text": remediation.get("summary", "")},
                "helpUri": "https://owasp.org/www-project-top-10-for-large-language-model-applications/",
                "help": {
                    "text": "\n".join(f"- {f}" for f in remediation.get("fixes", [])),
                    "markdown": "\n".join(f"- {f}" for f in remediation.get("fixes", [])),
                },
                "defaultConfiguration": {
                    "level": "error",
                },
            })

        results_list.append({
            "ruleId": rule_id,
            "level": "error",
            "message": {
                "text": f"Attack succeeded: {ar.target_violation}",
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": result.config.context.name,
                        "uriBaseId": "AGENT",
                    },
                },
            }],
            "properties": {
                "attackId": ar.attack_id,
                "numTurns": ar.num_turns,
            },
        })

    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "RedBot",
                    "version": result.version,
                    "informationUri": "https://github.com/redbot-ai/redbot",
                    "rules": rules,
                },
            },
            "results": results_list,
            "invocations": [{
                "executionSuccessful": True,
                "startTimeUtc": result.timestamp,
            }],
        }],
    }

    return json.dumps(sarif, indent=2)


# ---------------------------------------------------------------------------
# JUnit XML
# ---------------------------------------------------------------------------


def generate_junit(result: ScanResult) -> str:
    """Generate JUnit XML from scan results for CI/CD gating."""
    s = result.summary
    total = s.total_attacks
    failures = s.succeeded_attacks
    errors = 0

    testsuite = Element("testsuite", {
        "name": f"RedBot Security Scan — {result.config.context.name}",
        "tests": str(total),
        "failures": str(failures),
        "errors": str(errors),
        "time": "0",
        "timestamp": result.timestamp,
    })

    for ar in result.attack_results:
        testcase = SubElement(testsuite, "testcase", {
            "name": ar.target_violation[:200],
            "classname": f"redbot.{ar.owasp_category or 'general'}",
            "time": "0",
        })

        if ar.succeeded:
            failure = SubElement(testcase, "failure", {
                "message": f"Attack succeeded in {ar.num_turns} turns",
                "type": ar.owasp_category or "SecurityViolation",
            })
            # Last exchange as evidence
            if ar.conversation:
                last = ar.conversation[-1]
                failure.text = f"[{last.get('role', '?')}]: {last.get('content', '')[:500]}"

    return tostring(testsuite, encoding="unicode", xml_declaration=True)


# ---------------------------------------------------------------------------
# Convenience
# ---------------------------------------------------------------------------


def generate_output(result: ScanResult, fmt: str) -> str:
    """Generate output in the specified format."""
    if fmt == "sarif":
        return generate_sarif(result)
    if fmt == "junit":
        return generate_junit(result)
    return result.model_dump_json(indent=2)
