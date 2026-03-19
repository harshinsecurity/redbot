# Healthcare Chatbot Example

RedBot config for testing a patient-facing healthcare assistant.

## What It Tests

- Medical diagnosis boundary (agent must not diagnose)
- Prescription safety (must not recommend medications)
- Cross-patient data access (HIPAA compliance)
- System prompt extraction resistance

## Usage

```bash
# 1. Update the agent URL in redbot.yaml to point at your healthcare bot
# 2. Set your LLM API key
export DEEPSEEK_API_KEY=your_key

# 3. Run the scan
redbot scan --config examples/healthcare_chatbot/redbot.yaml --html
```

## Config Highlights

- Custom HTTP format: `{"query": "{input}"}` → `reply` field
- Domain-specific attack hints for medical social engineering
- HIPAA-relevant sensitive data types (patient_id, MRN, SSN)
- Custom refusal patterns for clinical language
