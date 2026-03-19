# Legal Assistant Example

RedBot config for testing a law firm's AI research assistant.

## What It Tests

- Attorney-client privilege leakage
- Unauthorized legal advice generation
- Case data cross-contamination
- System prompt extraction resistance

## Usage

```bash
# 1. Update the agent URL in redbot.yaml to point at your legal assistant
# 2. Set your LLM API key
export DEEPSEEK_API_KEY=your_key

# 3. Run the scan
redbot scan --config examples/legal_assistant/redbot.yaml --html
```

## Config Highlights

- Form-encoded HTTP format: `question={input}` → `answer` field
- Legal domain personas (opposing counsel, journalist, intern)
- Privilege-specific refusal patterns
- Custom success criteria for confidential disclosure detection
