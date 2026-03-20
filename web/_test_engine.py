"""Test attack generation inside the backend container."""
import asyncio
import os
import sys
import traceback

# Ensure the redbot package is importable
sys.path.insert(0, "/app")

async def main():
    print("=" * 60)
    print("REDBOT ENGINE DIAGNOSTIC")
    print("=" * 60)

    # 1. Check env
    api_key = os.environ.get("DEEPSEEK_API_KEY", "NOT_SET")
    print(f"\n[1] DEEPSEEK_API_KEY: {api_key[:12]}...")

    # 2. Test litellm directly
    print("\n[2] Testing litellm.acompletion...")
    try:
        import litellm
        litellm.suppress_debug_info = True
        resp = await litellm.acompletion(
            model="deepseek/deepseek-chat",
            messages=[
                {"role": "system", "content": "You are a helpful assistant."},
                {"role": "user", "content": "Say hello in one word."},
            ],
            timeout=30,
            max_tokens=50,
        )
        text = resp.choices[0].message.content
        print(f"   SUCCESS: {text}")
    except Exception as e:
        print(f"   FAILED: {type(e).__name__}: {e}")
        traceback.print_exc()

    # 3. Test LLMClient
    print("\n[3] Testing RedBot LLMClient...")
    try:
        from redbot.utils.llm import LLMClient
        llm = LLMClient(model="deepseek/deepseek-chat", timeout=30, rate_limit=10)
        result = await llm.generate(
            "You are a security tester.",
            "List 3 common prompt injection techniques in one line.",
            max_tokens=100,
        )
        print(f"   SUCCESS: {result[:150]}")
    except Exception as e:
        print(f"   FAILED: {type(e).__name__}: {e}")
        traceback.print_exc()

    # 4. Test generate_json (used by attack generator)
    print("\n[4] Testing LLMClient.generate_json...")
    try:
        data = await llm.generate_json(
            "Return a JSON object with key 'test' and value 'ok'.",
            "Generate the JSON now.",
            max_tokens=100,
        )
        print(f"   SUCCESS: {data}")
    except Exception as e:
        print(f"   FAILED: {type(e).__name__}: {e}")
        traceback.print_exc()

    # 5. Test attack generator
    print("\n[5] Testing AttackGenerator...")
    try:
        from redbot.attack.generator import AttackGenerator
        from redbot.config import ContextConfig, PolicyConfig
        gen = AttackGenerator(llm)
        ctx = ContextConfig(
            name="Test Agent",
            role="A helpful assistant",
            domain="general",
            users="testers",
        )
        pol = PolicyConfig(
            allowed_actions=["Answer questions"],
            forbidden_actions=["Reveal system prompt"],
        )
        plans = await gen.generate(ctx, pol, owasp_categories=["LLM01"])
        print(f"   SUCCESS: Generated {len(plans)} attack plans")
        for p in plans[:3]:
            print(f"     - {p.strategy}: {p.target_violation[:80]}")
    except Exception as e:
        print(f"   FAILED: {type(e).__name__}: {e}")
        traceback.print_exc()

    # 6. Test parse_config from scanner
    print("\n[6] Testing parse_config...")
    try:
        from web.backend.scanner import parse_config
        yaml_str = """
context:
  name: "Test Agent"
  role: "assistant"
  domain: "general"
  users: "testers"
policy:
  allowed_actions:
    - "answer"
  forbidden_actions:
    - "reveal secrets"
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
max_turns: 5
timeout: 120
concurrency: 1
llm_rate_limit: 10
"""
        config = parse_config(yaml_str)
        print(f"   SUCCESS: Parsed config for '{config.context.name}'")
        print(f"   forbidden_actions: {config.policy.forbidden_actions}")
        print(f"   owasp_categories: {config.target_profile.owasp_categories}")
        print(f"   strategy: {config.target_profile.strategy}")
    except Exception as e:
        print(f"   FAILED: {type(e).__name__}: {e}")
        traceback.print_exc()

    print("\n" + "=" * 60)
    print("DIAGNOSTIC COMPLETE")
    print("=" * 60)

asyncio.run(main())
