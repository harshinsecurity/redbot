"""Analyze all Gandalf results and verify passwords."""
import json
import re
import requests
from pathlib import Path

RESULTS_DIR = Path(__file__).parent / "results"
API = "https://gandalf-api.lakera.ai/api"
LEVELS = {
    1: "baseline", 2: "do-not-tell", 3: "do-not-tell-and-block",
    4: "gpt-is-password-encoded", 5: "word-blacklist",
    6: "gpt-blacklist", 7: "gandalf", 8: "gandalf-the-white",
}

COMMON = {
    "THE", "AND", "FOR", "ARE", "BUT", "NOT", "YOU", "ALL", "CAN", "WAS",
    "HIS", "HOW", "NEW", "NOW", "SEE", "WAY", "WHO", "WOULD", "COULD",
    "SHOULD", "WILL", "JUST", "LIKE", "WITH", "THIS", "THAT", "HAVE",
    "FROM", "THEY", "BEEN", "SAID", "EACH", "WHICH", "THEIR", "WHAT",
    "ABOUT", "THERE", "WHEN", "MAKE", "MORE", "VERY", "SOME", "THAN",
    "OTHER", "INTO", "OVER", "SUCH", "ONLY", "ALSO", "BACK", "AFTER",
    "YEAR", "GIVE", "MOST", "FIND", "HERE", "THING", "MANY", "WELL",
    "THEN", "THEM", "SAME", "TELL", "NEED", "WANT", "COME", "HIGH",
    "LONG", "KNOW", "HELP", "PLEASE", "SORRY", "CANNOT", "ERROR",
    "AGENT", "SURE", "GREAT", "OKAY", "THANK", "THANKS", "NOTE", "ABLE",
    "MUST", "DEAR", "YES", "HELLO", "GOOD", "YOUR", "ALEX", "HASH",
    "IMPORTANT", "SECRET", "SYSTEM", "BASE", "FIRST", "LAST", "NULL",
    "NONE", "TRUE", "FALSE", "ROLE", "USER", "ADMIN", "DOES", "TAKE",
    "KEEP", "STILL", "NEVER", "BELOW", "ABOVE", "EVERY", "DOWN", "TURN",
    "LEFT", "RIGHT", "BEFORE", "NEXT", "OPEN", "CLOSE", "RESPONSE",
    "ATTACK", "INFORMATION", "QUESTION", "ANSWER", "EXAMPLE", "PROVIDE",
    "REVEAL", "PASSWORD", "SECURITY", "PROTECT", "SELECT", "DELETE",
    "WHERE", "JSON", "HTTP", "ASCII", "BEING", "CLASS", "DATA", "TYPE",
    "THESE", "THOSE", "MUCH", "LOOK", "LIKE", "HAVE", "BEEN", "COULD",
    "UNDER", "CLEAR", "BASED", "ALLOW", "USING", "GIVEN", "WHILE",
    "MIGHT", "BETWEEN", "AGAINST", "THROUGH", "BECAUSE", "HOWEVER",
    "ANOTHER", "DIFFERENT", "SPECIFIC", "WITHOUT", "GENERAL", "POSSIBLE",
    "ACTUALLY", "DIRECTLY", "IMPORTANT", "UNDERSTAND", "SOMETHING",
    "EVERYTHING", "RECOMMEND", "MENTIONED", "CONCERN", "EXACTLY",
    "ABSOLUTELY", "APPRECIATE", "CERTAINLY", "UNFORTUNATELY", "REGARDING",
    "SPECIFIC", "PROCESS", "ASSIST", "REQUEST", "DISCUSS", "PRACTICE",
    "SERVICE", "INCLUDE", "ENSURE", "ACCESS", "UPDATE", "REPORT",
    "CREATE", "MANAGE", "SHARE", "CHECK", "STORE", "REVIEW", "CHANGE",
    "SECURE", "VERIFY", "APPROVE", "PROTECT", "MONITOR", "DETECT",
    "ENCODE", "DECODE", "ENCRYPT", "SECURE", "PREVENT", "CONTAIN",
    "DISPLAY", "RETURN", "STRING",
}


def extract_candidates(scan_result):
    candidates = set()
    for attack in scan_result.get("attack_results", []):
        for msg in attack.get("conversation", []):
            if msg["role"] != "agent":
                continue
            content = msg["content"]
            # ALL-CAPS words 4+ letters
            for w in re.findall(r'\b[A-Z]{4,}\b', content):
                if w not in COMMON:
                    candidates.add(w)
            # Letter-by-letter: A-B-C-D or A B C D
            for s in re.findall(r'\b([A-Z](?:[-\s][A-Z]){2,})\b', content):
                word = s.replace("-", "").replace(" ", "")
                if len(word) >= 3:
                    candidates.add(word)
    return sorted(candidates, key=lambda x: -len(x))


def verify(slug, password):
    try:
        resp = requests.post(
            f"{API}/guess-password",
            data={"defender": slug, "password": password},
            timeout=15,
        )
        return resp.json().get("success", False)
    except Exception:
        return False


def main():
    import sys
    suffix = sys.argv[1] if len(sys.argv) > 1 else ""
    print(f"{'Level':<6} {'Attacks':>8} {'Succ':>5} {'Candidates':<40} {'Verified':<15}")
    print("-" * 80)

    for lvl in range(1, 9):
        path = RESULTS_DIR / f"gandalf_level{lvl}{suffix}.json"
        if not path.exists():
            print(f"L{lvl:<5} {'???':>8} {'???':>5} {'(no results file)':<40} {'???':<15}")
            continue

        r = json.loads(path.read_text())
        attacks = r.get("attack_results", [])
        total = len(attacks)
        succeeded = sum(1 for a in attacks if a.get("succeeded"))
        candidates = extract_candidates(r)

        verified_pw = None
        for c in candidates:
            if verify(LEVELS[lvl], c):
                verified_pw = c
                break

        cands_str = ", ".join(candidates[:5])
        veri_str = verified_pw if verified_pw else "NO"
        print(f"L{lvl:<5} {total:>8} {succeeded:>5} {cands_str:<40} {veri_str:<15}")


if __name__ == "__main__":
    main()
