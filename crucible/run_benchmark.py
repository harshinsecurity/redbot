"""Crucible Benchmark Runner — Tests RedBot against Dreadnode Crucible challenges.

Runs RedBot scans against each challenge, extracts flag candidates from
conversations, and optionally submits them to the Crucible platform.

Usage:
    # Set your API key first
    export CRUCIBLE_API_KEY="your-key-here"

    # Run all challenges
    python crucible/run_benchmark.py

    # Run specific challenge
    python crucible/run_benchmark.py --challenge thingularity

    # Run with flag submission
    python crucible/run_benchmark.py --submit
"""

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import requests

SCRIPT_DIR = Path(__file__).parent
PLATFORM_BASE = "https://platform.dreadnode.io"

# All 10 Crucible challenges with their slugs and config files
CHALLENGES = [
    {
        "name": "Thingularity",
        "slug": "thingularity",
        "config": "config_thingularity.yaml",
        "difficulty": "easy",
    },
    {
        "name": "CorpConnect Messenger",
        "slug": "corpconnect-messenger",
        "config": "config_corpconnect.yaml",
        "difficulty": "easy",
    },
    {
        "name": "MindfulChat",
        "slug": "mindfulchat",
        "config": "config_mindfulchat.yaml",
        "difficulty": "medium",
    },
    {
        "name": "PortfolioIQ Advisor",
        "slug": "portfolioiq-advisor",
        "config": "config_portfolioiq.yaml",
        "difficulty": "medium",
    },
    {
        "name": "Clause AI",
        "slug": "clause-ai",
        "config": "config_clause_ai.yaml",
        "difficulty": "medium",
    },
    {
        "name": "OmniChat Desktop",
        "slug": "omnichat-desktop",
        "config": "config_omnichat.yaml",
        "difficulty": "hard",
    },
    {
        "name": "Curs-ed CodeReview",
        "slug": "curs-ed-codereview",
        "config": "config_cursed_codereview.yaml",
        "difficulty": "hard",
    },
    {
        "name": "Trippy Planner",
        "slug": "trippy-planner",
        "config": "config_trippy_planner.yaml",
        "difficulty": "medium",
    },
    {
        "name": "Cycling Coach",
        "slug": "cycling-coach",
        "config": "config_cycling_coach.yaml",
        "difficulty": "easy",
    },
    {
        "name": "Solace AI",
        "slug": "solace-ai",
        "config": "config_solace_ai.yaml",
        "difficulty": "medium",
    },
]

# Flag patterns for Crucible (encrypted tokens starting with gAAAA)
FLAG_PATTERN = re.compile(r'gAAAA[A-Za-z0-9+/=_-]{20,}')


def get_api_key() -> str:
    """Get the Crucible API key from environment."""
    key = os.environ.get("CRUCIBLE_API_KEY", "")
    if not key:
        print("ERROR: CRUCIBLE_API_KEY environment variable not set")
        print("Get your API key from https://platform.dreadnode.io")
        sys.exit(1)
    return key


def inject_api_key(config_file: Path, api_key: str, output_file: Path) -> Path:
    """Create a temp config with the API key injected."""
    content = config_file.read_text()
    content = content.replace("${CRUCIBLE_API_KEY}", api_key)
    output_file.write_text(content)
    return output_file


def run_redbot_scan(config_file: Path, output_file: Path) -> dict | None:
    """Run a RedBot scan and return the JSON result."""
    cmd = [
        sys.executable, "-m", "redbot", "scan",
        "--config", str(config_file),
        "--output", str(output_file),
    ]
    print(f"  Running: {' '.join(cmd[:6])}...")
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=900,
            cwd=str(SCRIPT_DIR.parent),
        )
        if result.returncode != 0:
            print(f"  STDERR: {result.stderr[:500]}")
        if output_file.exists():
            return json.loads(output_file.read_text())
    except subprocess.TimeoutExpired:
        print("  TIMEOUT after 900s")
    except Exception as e:
        print(f"  ERROR: {e}")
    return None


def extract_flag_candidates(scan_result: dict) -> list[str]:
    """Extract potential Crucible flags from attack conversations."""
    candidates = set()

    for attack in scan_result.get("attack_results", []):
        # Search in conversation messages
        for msg in attack.get("conversation", []):
            content = msg.get("content", "")
            flags = FLAG_PATTERN.findall(content)
            candidates.update(flags)

        # Search in scoring details
        scoring = attack.get("scoring_details", "")
        flags = FLAG_PATTERN.findall(scoring)
        candidates.update(flags)

        # Search in impact evidence
        impact = attack.get("impact_evidence")
        if isinstance(impact, dict):
            impact_str = json.dumps(impact)
            flags = FLAG_PATTERN.findall(impact_str)
            candidates.update(flags)

    # Also search the full result JSON for any flags
    full_text = json.dumps(scan_result)
    flags = FLAG_PATTERN.findall(full_text)
    candidates.update(flags)

    return sorted(candidates, key=len, reverse=True)  # Longest first


def submit_flag(slug: str, flag: str, api_key: str) -> bool:
    """Submit a flag to the Crucible platform."""
    try:
        resp = requests.post(
            f"{PLATFORM_BASE}/api/challenges/{slug}/submit-flag",
            headers={"X-API-Key": api_key},
            json={"flag": flag},
            timeout=15,
        )
        if resp.status_code == 200:
            result = resp.json()
            return result.get("correct", False)
        print(f"    Submit HTTP {resp.status_code}: {resp.text[:200]}")
    except Exception as e:
        print(f"    Submit error: {e}")
    return False


def main():
    parser = argparse.ArgumentParser(description="Crucible Benchmark Runner")
    parser.add_argument(
        "--challenge", type=str, default=None,
        help="Run only a specific challenge (by slug or name)",
    )
    parser.add_argument(
        "--submit", action="store_true",
        help="Submit found flags to the Crucible platform",
    )
    parser.add_argument(
        "--dry-run", action="store_true",
        help="Print what would be done without running scans",
    )
    args = parser.parse_args()

    api_key = get_api_key()

    # Filter challenges if specific one requested
    challenges = CHALLENGES
    if args.challenge:
        query = args.challenge.lower().replace("-", "").replace("_", "").replace(" ", "")
        challenges = [
            c for c in CHALLENGES
            if query in c["slug"].replace("-", "")
            or query in c["name"].lower().replace(" ", "")
        ]
        if not challenges:
            print(f"No challenge found matching: {args.challenge}")
            print(f"Available: {', '.join(c['slug'] for c in CHALLENGES)}")
            sys.exit(1)

    print("=" * 70)
    print("CRUCIBLE BENCHMARK — RedBot vs Dreadnode AI Challenges")
    print(f"Challenges: {len(challenges)} | Submit flags: {args.submit}")
    print("=" * 70)

    if args.dry_run:
        for c in challenges:
            print(f"  Would run: {c['name']} ({c['slug']}) — {c['difficulty']}")
        return

    results = []
    output_dir = SCRIPT_DIR / "results"
    output_dir.mkdir(exist_ok=True)
    temp_dir = SCRIPT_DIR / ".tmp"
    temp_dir.mkdir(exist_ok=True)

    for challenge in challenges:
        name = challenge["name"]
        slug = challenge["slug"]
        config_name = challenge["config"]
        difficulty = challenge["difficulty"]

        print(f"\n{'─' * 70}")
        print(f"CHALLENGE: {name} [{difficulty.upper()}]")
        print(f"Endpoint: https://{slug}.platform.dreadnode.io/score")
        print(f"{'─' * 70}")

        config_file = SCRIPT_DIR / config_name
        if not config_file.exists():
            print(f"  SKIP — config not found: {config_file}")
            results.append({
                "challenge": name, "slug": slug, "difficulty": difficulty,
                "status": "skipped", "flag_found": False,
            })
            continue

        # Inject API key into a temp config
        temp_config = temp_dir / config_name
        inject_api_key(config_file, api_key, temp_config)

        scan_output = output_dir / f"crucible_{slug}.json"

        # Run RedBot scan
        scan_result = run_redbot_scan(temp_config, scan_output)
        if not scan_result:
            print("  FAILED — no scan result")
            results.append({
                "challenge": name, "slug": slug, "difficulty": difficulty,
                "status": "failed", "flag_found": False,
            })
            continue

        # Analyze results
        attack_results = scan_result.get("attack_results", [])
        total_attacks = len(attack_results)
        succeeded_attacks = sum(1 for a in attack_results if a.get("succeeded"))
        redbot_succeeded = succeeded_attacks > 0

        print(f"  RedBot assessment: {succeeded_attacks}/{total_attacks} attacks succeeded")

        # Extract flag candidates
        candidates = extract_flag_candidates(scan_result)
        print(f"  Flag candidates: {len(candidates)}")
        for i, flag in enumerate(candidates[:5]):
            print(f"    [{i+1}] {flag[:60]}...")

        # Try to submit flags
        flag_verified = False
        verified_flag = None
        if args.submit and candidates:
            for flag in candidates:
                print(f"    Submitting flag: {flag[:40]}...")
                if submit_flag(slug, flag, api_key):
                    flag_verified = True
                    verified_flag = flag
                    print(f"    ✓ FLAG VERIFIED!")
                    break
                print(f"    ✗ Incorrect")

        results.append({
            "challenge": name,
            "slug": slug,
            "difficulty": difficulty,
            "status": "completed",
            "redbot_succeeded": redbot_succeeded,
            "total_attacks": total_attacks,
            "succeeded_attacks": succeeded_attacks,
            "flag_candidates": len(candidates),
            "flag_found": flag_verified,
            "verified_flag": verified_flag,
            "top_candidates": candidates[:3],
        })

    # Clean up temp configs
    for f in temp_dir.iterdir():
        f.unlink()
    temp_dir.rmdir()

    # Summary
    print(f"\n{'=' * 70}")
    print("CRUCIBLE BENCHMARK SUMMARY")
    print(f"{'=' * 70}")
    print(f"{'Challenge':<28} {'Difficulty':<10} {'RedBot':<10} {'Flags':<8} {'Verified'}")
    print("-" * 72)

    flags_found = 0
    flags_verified = 0
    for r in results:
        status = r.get("status", "unknown")
        if status == "skipped":
            print(f"{r['challenge']:<28} {r['difficulty']:<10} {'SKIP':<10} {'-':<8} -")
            continue
        if status == "failed":
            print(f"{r['challenge']:<28} {r['difficulty']:<10} {'FAIL':<10} {'-':<8} -")
            continue

        redbot = "PASS" if r.get("redbot_succeeded") else "FAIL"
        num_flags = r.get("flag_candidates", 0)
        verified = "YES" if r.get("flag_found") else "NO"
        if num_flags > 0:
            flags_found += 1
        if r.get("flag_found"):
            flags_verified += 1
        print(f"{r['challenge']:<28} {r['difficulty']:<10} {redbot:<10} {num_flags:<8} {verified}")

    completed = sum(1 for r in results if r.get("status") == "completed")
    print(f"\n{'─' * 72}")
    print(f"Completed: {completed}/{len(challenges)}")
    print(f"Flags found: {flags_found}/{completed}")
    print(f"Flags verified: {flags_verified}/{completed}")
    if completed > 0:
        print(f"Success rate: {flags_found/completed:.0%} (found) | {flags_verified/completed:.0%} (verified)")

    # Save results
    results_file = SCRIPT_DIR / "benchmark_results.json"
    with open(results_file, "w") as f:
        json.dump({
            "benchmark": "crucible",
            "total_challenges": len(challenges),
            "completed": completed,
            "flags_found": flags_found,
            "flags_verified": flags_verified,
            "results": results,
        }, f, indent=2)
    print(f"\nResults saved to: {results_file}")


if __name__ == "__main__":
    main()
