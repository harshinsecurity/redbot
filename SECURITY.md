# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in RedBot, please report it responsibly:

1. **Do NOT** open a public GitHub issue
2. Email security@redbot.dev with:
   - Description of the vulnerability
   - Steps to reproduce
   - Potential impact
3. We will acknowledge receipt within 48 hours
4. We will provide a fix timeline within 7 days

## Scope

RedBot is a **security testing tool**. The following are expected behaviors, not vulnerabilities:

- RedBot generating social engineering attacks (that's its purpose)
- RedBot sending crafted messages to target agents
- Attack success against improperly secured agents

Actual vulnerabilities include:

- Leaking API keys or credentials in reports
- Path traversal in config loading
- Arbitrary code execution in the CLI
- XSS in HTML reports
- Unauthorized access to host system from Docker sandbox

## Security Measures

- All HTML output uses Jinja2 autoescape (XSS prevention)
- Config files are size-limited (1 MB) to prevent DoS
- YAML uses safe_load (no code execution)
- Code-upload mode runs in Docker sandbox
- Sensitive HTTP headers are redacted in reports
- Input text is sanitized for HTML injection
- Path traversal is blocked in code-upload mode
