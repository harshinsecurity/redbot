# Contributing to RedBot

Thank you for your interest in contributing to RedBot! We welcome bug reports, feature requests, documentation improvements, and code contributions.

## Code of Conduct

Be respectful and constructive. We follow the [Contributor Covenant](https://www.contributor-covenant.org/version/2/1/code_of_conduct/) code of conduct.

## Development Setup

```bash
git clone https://github.com/redbot-ai/redbot
cd redbot
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

## Running Tests

```bash
# All unit tests
pytest tests/unit/ -v

# With coverage
pytest tests/unit/ --cov=redbot --cov-report=term-missing

# Single test
pytest tests/unit/test_config.py -v
```

## Code Style

We use [Ruff](https://docs.astral.sh/ruff/) for linting and formatting:

```bash
ruff check .       # Lint
ruff format .      # Format
```

## Pull Request Process

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/my-feature`)
3. Make your changes
4. Ensure tests pass (`pytest tests/unit/ -v`)
5. Ensure lint passes (`ruff check .`)
6. Commit with a clear message
7. Push and open a Pull Request

## Adding New Attack Strategies

1. Add the strategy name and description to `redbot/attack/prompts.py` in `STRATEGY_DESCRIPTIONS`
2. Add detailed attacker instructions to `redbot/execution/orchestrator.py` in `_STRATEGY_INSTRUCTIONS`
3. Add keyword matching rules to `STRATEGY_MATCHING` in `redbot/attack/prompts.py`
4. Add a test in `tests/unit/test_strategies.py`

## Adding New Examples

1. Create a directory under `examples/`
2. Include at minimum a `redbot.yaml` config file
3. For full demos, include an `agent.py` and `README.md`
