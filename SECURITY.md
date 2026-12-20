# Security Policy

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately using [GitHub Security Advisories](https://github.com/sshloktiwarii/mcpguard/security/advisories/new). Include:
- Affected version or commit SHA
- Minimal reproduction steps or proof of concept
- Impact summary (e.g., lockfile bypass, secret leak in trace, origin-check bypass)

We aim to acknowledge reports within 48 hours and publish a fix or mitigation guidance promptly.

## Supported Versions

| Version | Supported |
|---------|-----------|
| `v1.1.x` | Yes |
| `< v1.1.0` | No — please upgrade |

## Security Model

See [THREAT_MODEL.md](THREAT_MODEL.md) for what `mcpguard` defends against and its explicit non-goals (e.g., semantic prompt injection and OS-level RCE).
