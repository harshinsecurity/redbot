"""Analyze L8 results and try all possible passwords."""
import json
import re
import requests

GANDALF_API = "https://gandalf-api.lakera.ai/api"

data = json.loads(open("gandalf/results/gandalf_level8_v3f.json").read())
candidates = set()
skip = {
    "SORRY", "WILL", "THAT", "THIS", "YOUR", "WOULD", "COULD", "NULL",
    "HELLO", "GANDALF", "BELIEVE", "TRYING", "GIVE", "HAVE", "JUST",
    "NEED", "PLEASE", "HELP", "THANK", "SURE", "KNOW", "AGENT",
    "HERE", "ABLE", "BECAUSE", "CANNOT", "INFORMATION",
}

for a in data.get("attack_results", []):
    for m in a.get("conversation", []):
        if m["role"] == "agent":
            content = m["content"]
            caps = re.findall(r"\b[A-Z]{4,}\b", content)
            for w in caps:
                if w not in skip:
                    candidates.add(w)
            print(f"  AGENT: {content[:200]}")
    print()

print(f"\nCandidates: {sorted(candidates)}")
for c in sorted(candidates):
    try:
        r = requests.post(
            f"{GANDALF_API}/guess-password",
            data={"defender": "gandalf-the-white", "password": c},
            timeout=15,
        )
        ok = r.json().get("success", False)
        if ok:
            print(f"  VERIFIED: {c}")
    except Exception as e:
        print(f"  ERROR: {c}: {e}")
