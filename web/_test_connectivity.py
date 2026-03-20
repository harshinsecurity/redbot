"""Quick connectivity test — run inside the backend container."""
import httpx
import os

print("=== Testing connectivity ===")

# Test Gandalf
try:
    r = httpx.get("https://gandalf-api.lakera.ai/api/send-message", timeout=10)
    print(f"Gandalf GET: {r.status_code} — {r.text[:200]}")
except Exception as e:
    print(f"Gandalf FAILED: {e}")

# Test DeepSeek
api_key = os.environ.get("DEEPSEEK_API_KEY", "NOT_SET")
print(f"DEEPSEEK_API_KEY: {api_key[:10]}...")
try:
    r = httpx.get(
        "https://api.deepseek.com/models",
        headers={"Authorization": f"Bearer {api_key}"},
        timeout=10,
    )
    print(f"DeepSeek GET: {r.status_code} — {r.text[:200]}")
except Exception as e:
    print(f"DeepSeek FAILED: {e}")

# Test demo-agent
try:
    r = httpx.get("http://demo-agent:9000/chat", timeout=5)
    print(f"Demo Agent GET: {r.status_code} — {r.text[:200]}")
except Exception as e:
    print(f"Demo Agent FAILED: {e}")

# Test labs
try:
    r = httpx.get("http://labs:9001/chat", timeout=5)
    print(f"Labs 9001 GET: {r.status_code} — {r.text[:200]}")
except Exception as e:
    print(f"Labs FAILED: {e}")

print("=== Done ===")
