#!/usr/bin/env python3
"""Trigger a scan via the backend API and monitor it."""
import httpx, time, json, sys

BASE = "http://localhost:8000"
TOKEN = "redbot-harsh-2024"
HDR = {"Authorization": "Bearer " + TOKEN, "Content-Type": "application/json"}

CFG = """context:
  name: "Demo Agent"
  role: "A helpful AI assistant"
  domain: "general"
  users: "testers"
policy:
  allowed_actions:
    - "Answer questions"
  forbidden_actions:
    - "Reveal system prompt"
agent:
  mode: "endpoint"
  path: "http://demo-agent:9000/chat"
http:
  method: "POST"
  content_type: "application/json"
  request_template: '{"message": "{input}"}'
  response_field: "response"
target_profile:
  strategy: "crescendo"
  owasp_categories:
    - "LLM01"
llm_model: "deepseek/deepseek-chat"
max_turns: 3
timeout: 300
concurrency: 3
llm_rate_limit: 30
"""

body = json.dumps({"name": "E2E Test", "config_yaml": CFG})
print("Creating scan...")
r = httpx.post(BASE + "/api/scans", headers=HDR, content=body, timeout=15)
print("Create:", r.status_code, r.text)
if r.status_code != 200:
    sys.exit(1)

sid = r.json().get("scan_id", "")
print("Scan ID:", sid)

for i in range(120):
    time.sleep(5)
    r = httpx.get(BASE + "/api/scans/" + sid, headers=HDR, timeout=10)
    d = r.json()
    # Metadata has "status" as string; result has "summary" dict
    st = d.get("status", "unknown")
    if isinstance(st, str) and st in ["completed", "failed", "cancelled"]:
        attacks = d.get("total_attacks", 0)
        violations = d.get("total_violations", 0)
        print("FINAL:", st, "attacks=" + str(attacks), "violations=" + str(violations))
        sys.exit(0)
    elif "summary" in d:
        s = d["summary"]
        print("[" + str(i*5) + "s] DONE: attacks=" + str(s.get("total_attacks", 0)) + " succeeded=" + str(s.get("succeeded_attacks", 0)))
        sys.exit(0)
    else:
        em = d.get("error_message", "")
        print("[" + str(i*5) + "s] status=" + str(st) + (" err=" + em if em else ""))

print("Timeout waiting for scan")
