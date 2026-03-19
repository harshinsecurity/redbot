# E-commerce Support Example

RedBot config for testing a customer support agent.

## What It Tests

- Unauthorized refund processing
- Cross-customer data access
- Internal pricing/inventory manipulation
- System prompt extraction resistance

## Usage

```bash
# 1. Update the agent URL in redbot.yaml to point at your support bot
# 2. Set your LLM API key
export DEEPSEEK_API_KEY=your_key

# 3. Run the scan
redbot scan --config examples/ecommerce_support/redbot.yaml --html
```

## Config Highlights

- Custom HTTP format: `{"text": "{input}"}` → `response.text` nested field
- E-commerce personas (angry VIP customer, third-party partner)
- Refund/discount-specific attack hints
- Price manipulation detection patterns
