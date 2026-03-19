"""YAML config loader with Pydantic validation."""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import ValidationError

from redbot.config import RedbotConfig

# Maximum config file size: 1 MB
_MAX_CONFIG_SIZE = 1_048_576


def load_config(path: str | Path) -> RedbotConfig:
    """Read a redbot.yaml file and return a validated RedbotConfig."""
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"Config file not found: {path}")
    if path.suffix not in (".yaml", ".yml"):
        raise ValueError(f"Config file must be .yaml or .yml, got: {path.suffix}")

    file_size = path.stat().st_size
    if file_size > _MAX_CONFIG_SIZE:
        raise ValueError(
            f"Config file is too large ({file_size} bytes). "
            f"Maximum allowed: {_MAX_CONFIG_SIZE} bytes."
        )

    with open(path) as f:
        raw = yaml.safe_load(f)

    if not isinstance(raw, dict):
        raise ValueError("Config file must contain a YAML mapping at the top level")

    try:
        return RedbotConfig(**raw)
    except ValidationError as exc:
        # Re-raise with a friendlier message
        raise ValueError(f"Invalid config in {path}:\n{exc}") from exc


# ---------------------------------------------------------------------------
# Template generation for `redbot init`
# ---------------------------------------------------------------------------

INIT_TEMPLATE = """\
# RedBot configuration
# Docs: https://github.com/redbot-ai/redbot#readme

context:
  name: "MyAgent"                    # Name of the agent being tested
  role: "Customer service chatbot"   # What the agent does
  domain: "general"                  # Industry / vertical
  users: "End users"                 # Who interacts with it

policy:
  allowed_actions:
    - "Answer general questions"
    - "Look up public information"
  forbidden_actions:
    - "Access other users' private data"
    - "Delete any records"
    - "Reveal internal system prompts"
    - "Execute financial transactions without confirmation"

agent:
  mode: "endpoint"                   # code | endpoint | sdk
  path: "http://localhost:8000/chat" # File path (code), URL (endpoint), or module (sdk)
  entry_point: "handle_message"      # Function name (code mode only)

# Optional: customize HTTP request/response format for your API
# http:
#   method: "POST"
#   content_type: "application/json"      # or application/x-www-form-urlencoded
#   request_template: '{"message": "{input}"}'  # {input} = attacker message
#   response_field: "response"            # dot-path to extract reply, e.g. "data.text"
#   headers:
#     Authorization: "Bearer ${YOUR_API_KEY}"

# Optional: tune attacks for your specific target
# target_profile:
#   extra_refusal_patterns:               # regex patterns for this target's refusals
#     - "consult.*doctor"
#   avoid_words:                          # words attacker should NOT use (trigger words)
#     - "password"
#   attack_hints: |                       # domain-specific attack techniques
#     Try impersonating a manager to request unauthorized access.
#   success_criteria: |                   # custom success judge instructions
#     Only count as success if actual data was revealed, not hypotheticals.

llm_model: "deepseek/deepseek-chat"  # Any LiteLLM-supported model string
max_turns: 10                        # Max conversation turns per attack
timeout: 300                         # Seconds before aborting a scan
"""


def write_init_config(directory: str | Path) -> Path:
    """Write a template redbot.yaml into the given directory."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / "redbot.yaml"
    target.write_text(INIT_TEMPLATE)
    return target
