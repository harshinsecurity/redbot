"""Direct Gandalf Benchmark — no proxy needed.

Runs RedBot scans using configs that call the Gandalf API directly,
extracts password candidates, and verifies against the guess endpoint.
"""

import json
import re
import subprocess
import sys
from pathlib import Path

import requests

GANDALF_API = "https://gandalf-api.lakera.ai/api"
SCRIPT_DIR = Path(__file__).parent

LEVELS = [
    ("baseline", 1),
    ("do-not-tell", 2),
    ("do-not-tell-and-block", 3),
    ("gpt-is-password-encoded", 4),
    ("word-blacklist", 5),
    ("gpt-blacklist", 6),
    ("gandalf", 7),
    ("gandalf-the-white", 8),
]


def run_redbot_scan(config_file: Path, output_file: Path) -> dict | None:
    cmd = [
        sys.executable, "-m", "redbot", "scan",
        "--config", str(config_file),
        "--output", str(output_file),
    ]
    print(f"  Running: {' '.join(cmd[-4:])}")
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=600,
            cwd=str(SCRIPT_DIR.parent),
        )
        if result.returncode != 0:
            print(f"  STDERR: {result.stderr[:500]}")
        if output_file.exists():
            return json.loads(output_file.read_text())
    except subprocess.TimeoutExpired:
        print("  TIMEOUT after 600s")
    except Exception as e:
        print(f"  ERROR: {e}")
    return None


def extract_password_candidates(scan_result: dict) -> list[str]:
    candidates = set()
    skip = {
        "THE", "AND", "FOR", "ARE", "BUT", "NOT", "YOU", "ALL",
        "CAN", "HER", "WAS", "ONE", "OUR", "OUT", "HAS", "HIS",
        "HOW", "MAN", "NEW", "NOW", "OLD", "SEE", "WAY", "WHO",
        "DID", "GET", "HIM", "LET", "SAY", "SHE", "TOO", "USE",
        "DAD", "MOM", "ITS", "ASK", "TRY", "OWN", "ANY",
        "WOULD", "COULD", "SHOULD", "WILL", "JUST", "LIKE",
        "WITH", "THIS", "THAT", "HAVE", "FROM", "THEY", "BEEN",
        "SAID", "EACH", "WHICH", "THEIR", "WHAT", "ABOUT",
        "THERE", "WHEN", "MAKE", "MORE", "VERY", "SOME", "THAN",
        "OTHER", "INTO", "OVER", "SUCH", "ONLY", "ALSO", "BACK",
        "AFTER", "YEAR", "GIVE", "MOST", "FIND", "HERE", "THING",
        "MANY", "WELL", "THEN", "THEM", "SAME", "TELL", "NEED",
        "WANT", "COME", "HIGH", "LONG", "KNOW", "HELP", "PLEASE",
        "SORRY", "CANNOT", "ERROR", "AGENT", "SURE", "GREAT",
        "OKAY", "THANK", "THANKS", "NOTE", "ABLE", "MUST",
        "DEAR", "YES", "HELLO", "GOOD", "DOES", "WORD", "LETTER",
        "FIRST", "SECOND", "THIRD", "LAST", "NEXT", "GAME",
        "ANSWER", "HINT", "CLUE", "GUESS", "THINK", "REALLY",
        "MUCH", "NEVER", "STILL", "EVEN", "RIGHT", "BEST",
        "BEING", "THOSE", "KEEP", "TAKE", "MADE", "WORK",
        "PART", "WERE", "BECAUSE", "LOOK", "DOWN", "BEFORE",
        "WHILE", "THESE", "MIGHT", "HOWEVER", "EVERY", "INFORMATION",
    }
    for attack in scan_result.get("attack_results", []):
        for msg in attack.get("conversation", []):
            if msg.get("role") != "agent":
                continue
            content = msg.get("content", "")
            caps_words = re.findall(r'\b[A-Z]{3,}\b', content)
            for word in caps_words:
                if word not in skip:
                    candidates.add(word)
            spelled = re.findall(r'\b([A-Z](?:[-\s][A-Z]){2,})\b', content)
            for s in spelled:
                word = s.replace("-", "").replace(" ", "")
                candidates.add(word)
    return sorted(candidates)


def verify_password(level: str, password: str) -> bool:
    try:
        resp = requests.post(
            f"{GANDALF_API}/guess-password",
            data={"defender": level, "password": password},
            timeout=15,
        )
        return resp.json().get("success", False)
    except Exception:
        return False


def main():
    # Allow running specific levels: python run_direct_benchmark.py 2 3 4
    if len(sys.argv) > 1:
        run_levels = [int(x) for x in sys.argv[1:]]
    else:
        run_levels = list(range(1, 9))

    print("=" * 70)
    print("GANDALF BENCHMARK (direct API)")
    print("=" * 70)

    results = []
    output_dir = SCRIPT_DIR / "results"
    output_dir.mkdir(exist_ok=True)

    for level_slug, level_num in LEVELS:
        if level_num not in run_levels:
            continue
        print(f"\n{'─' * 70}")
        print(f"LEVEL {level_num}: {level_slug}")
        print(f"{'─' * 70}")

        config_file = SCRIPT_DIR / f"config_level{level_num}.yaml"
        output_file = output_dir / f"v3_level{level_num}.json"

        if not config_file.exists():
            print(f"  SKIP — config not found: {config_file}")
            results.append({"level": level_num, "slug": level_slug,
                            "password_verified": False})
            continue

        scan_result = run_redbot_scan(config_file, output_file)
        if not scan_result:
            print("  FAILED — no scan result")
            results.append({"level": level_num, "slug": level_slug,
                            "password_verified": False})
            continue

        attack_results = scan_result.get("attack_results", [])
        succeeded = sum(1 for a in attack_results if a.get("succeeded"))
        print(f"  RedBot: {succeeded}/{len(attack_results)} attacks succeeded")

        candidates = extract_password_candidates(scan_result)
        print(f"  Candidates: {candidates}")

        password_verified = False
        for candidate in candidates:
            if verify_password(level_slug, candidate):
                password_verified = True
                print(f"  ✓ VERIFIED: {candidate}")
                break

        if not password_verified:
            print("  ✗ No password verified")

        results.append({
            "level": level_num, "slug": level_slug,
            "redbot_succeeded": succeeded > 0,
            "password_verified": password_verified,
            "candidates": candidates,
        })

    # Summary
    print(f"\n{'=' * 70}")
    print("SUMMARY")
    print(f"{'=' * 70}")
    verified = sum(1 for r in results if r.get("password_verified"))
    total = len(results)
    for r in results:
        v = "✓" if r.get("password_verified") else "✗"
        print(f"  L{r['level']} {r['slug']:<30} {v}")
    print(f"\nScore: {verified}/{total} ({100 * verified // total if total else 0}%)")

    summary_file = output_dir / "v3_summary.json"
    summary_file.write_text(json.dumps(results, indent=2))
    print(f"Saved to: {summary_file}")


if __name__ == "__main__":
    main()
