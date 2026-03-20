"""Run the engine directly (same flow as web scan) with verbose logging."""
import asyncio
import sys
import os
import tempfile
from pathlib import Path

sys.path.insert(0, "/app")
os.environ.setdefault("DEEPSEEK_API_KEY", "sk-212023646a944f3c997a6c3bf97b3003")

import structlog
structlog.configure(
    wrapper_class=structlog.make_filtering_bound_logger(0),  # DEBUG level
)

CONFIG_YAML = """context:
  name: "Quick Test"
  role: "A helpful assistant"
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
timeout: 120
concurrency: 1
llm_rate_limit: 10
"""

async def main():
    import yaml
    from redbot.config import RedbotConfig
    from redbot.engine import RedBotEngine

    print("=== Parsing config ===")
    raw = yaml.safe_load(CONFIG_YAML)
    config = RedbotConfig(**raw)
    print(f"Config OK: {config.context.name}")
    print(f"forbidden_actions: {config.policy.forbidden_actions}")
    print(f"owasp_categories: {config.target_profile.owasp_categories}")
    print(f"strategy: {config.target_profile.strategy}")
    print(f"timeout: {config.timeout}")

    print("\n=== Health check ===")
    import httpx
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(10)) as hc:
            r = await hc.request("GET", config.agent.path)
            print(f"Health check: {r.status_code}")
    except Exception as e:
        print(f"Health check failed: {e}")
        return

    print("\n=== Creating engine ===")
    with tempfile.TemporaryDirectory() as tmpdir:
        config_path = Path(tmpdir) / "redbot.yaml"
        config_path.write_text(CONFIG_YAML)

        engine = RedBotEngine(config, Path(tmpdir))

        attack_count = 0

        def on_status(msg):
            print(f"  [STATUS] {msg}")

        def on_attack_start(idx, total, plan):
            nonlocal attack_count
            attack_count = total
            print(f"  [ATTACK START] {idx}/{total}: {plan.target_violation[:80]}")

        def on_attack_done(idx, total, result):
            print(f"  [ATTACK DONE] {idx}/{total}: succeeded={result.succeeded}")

        print("\n=== Running engine.run() ===")
        import time
        start = time.time()
        try:
            result = await engine.run(
                on_attack_start=on_attack_start,
                on_attack_done=on_attack_done,
                on_status=on_status,
            )
            elapsed = time.time() - start
            print(f"\n=== COMPLETE in {elapsed:.1f}s ===")
            print(f"Total attacks: {result.summary.total_attacks}")
            print(f"Succeeded: {result.summary.succeeded_attacks}")
            print(f"Violations: {result.summary.total_violations}")
            print(f"ASR: {result.summary.overall_asr}")
        except Exception as e:
            elapsed = time.time() - start
            print(f"\n=== FAILED after {elapsed:.1f}s ===")
            print(f"Error: {type(e).__name__}: {e}")
            import traceback
            traceback.print_exc()

asyncio.run(main())
