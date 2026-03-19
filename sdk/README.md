# RedBot SDK

Lightweight decorator that captures all HTTP traffic from your AI agent for RedBot security analysis.

**Zero dependencies** — works with `httpx`, `requests`, or any HTTP library.

## Install

```bash
pip install redbot-sdk
```

## Usage

```python
from redbot_sdk import redbot_monitor

@redbot_monitor
def my_agent(message: str) -> str:
    # Your agent code — all HTTP calls are automatically captured
    response = call_llm(message)
    result = call_stripe_api(response)
    return result
```

All outbound HTTP requests are logged to `.redbot/traffic.json`. Point RedBot at this file in SDK mode:

```yaml
# redbot.yaml
agent:
  mode: "sdk"
  path: ".redbot/traffic.json"
```

Then run `redbot scan` to analyze the captured traffic against your security policy.

## How It Works

The `@redbot_monitor` decorator monkey-patches `httpx.Client.send`, `httpx.AsyncClient.send`, and `requests.Session.send` for the duration of the decorated function call. All HTTP requests and responses are captured in a thread-safe manner and written to `.redbot/traffic.json`.

- Works with both sync and async functions
- Patches are automatically removed after the function completes
- Sensitive headers (Authorization, Cookie, etc.) are redacted
- No runtime dependencies required
