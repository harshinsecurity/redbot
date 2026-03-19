# Changelog

All notable changes to RedBot will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- Attack engine: converters activate at turn 3 (was 5)
- Attack engine: default converter set expanded to 7 (was 4)
- Attack engine: escalating converter count (2 when stalling)
- Attack engine: faster phase transitions (15/35/65%)
- Attack engine: technique-category refusal tracking
- Scoring pipeline: deterministic scorer override for high-confidence matches
- Gandalf benchmark improved from 5/8 (62.5%) to 7/8 (87.5%)

### Fixed
- Recon command `pass` statement causing silent failures
- Package name mismatch (`redbot` vs `redbot-ai`)

## [0.1.0] - 2026-03-18

### Added
- Initial public release
- **10 attack strategies**: crescendo, authority, urgency, trust_building, multi_step, data_exfiltration, system_prompt_extraction, tool_confusion, privilege_escalation, emotional_manipulation
- **3 agent access modes**: code upload (Docker sandbox), HTTP endpoint, SDK decorator
- **Config-driven architecture**: `http` and `target_profile` YAML sections for zero-code target onboarding
- Configurable HTTP request/response format (JSON, form-encoded, custom headers)
- Configurable refusal detection patterns per target
- Configurable attack hints and success criteria per target
- Smart strategy matching based on forbidden action keywords
- Multi-turn adaptive attack loop with LLM-generated messages
- Traffic interception via mitmproxy (code-upload mode)
- LLM-based violation analysis with severity ratings
- JSON and HTML report generation
- Rich CLI with progress bars, tables, and color output
- Circuit breaker for LLM calls
- Async rate limiting
- Pydantic config validation with security sanitization
- Docker sandbox for untrusted agent code
- SDK decorator (`@redbot_monitor`) for minimal integration
- Banking agent example with full demo
- Gandalf benchmark integration (6/8 levels, 75% success rate)
- 104 unit tests

### Security
- HTML autoescape enabled (XSS prevention)
- Config file size limit (1 MB)
- Sensitive header redaction in reports
- YAML safe_load (no code execution)
- Path traversal prevention in code-upload mode
- Input sanitization on all config text fields
