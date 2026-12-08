# Security Policy — AIOps Incident Triage Engine

## Supported Versions

| Version | Supported |
| :--- | :---: |
| main (latest) | Yes |

## Security & Threat Model

This service is hardened against adversarial LLM and infrastructure attack vectors (see [SECURITY.md](SECURITY.md)):

| Attack Vector | Mitigation Control | Module |
| :--- | :--- | :--- |
| Credential & PII Leakage | Regex redaction of DB URIs, JWTs, AWS keys, Bearer tokens, emails, IPs, and user paths prior to LLM inference | src/security/masker.py |
| Unicode Homoglyph Secret Bypass | NFKC normalization and zero-width character stripping before regex secret scanning | src/security/masker.py |
| Log-to-Agent Prompt Injection | Untrusted logs isolated inside <untrusted_log> XML tags with explicit system-level command refusal rules | src/core/prompts.py |
| Context Window DoS | Head-tail token truncation (25% context + 75% traceback, max_tokens=768) & payload cap (50KB) | src/security/masker.py |

## Reporting a Vulnerability

Please report suspected security vulnerabilities via GitHub Security Advisories or private issue disclosure before public release.