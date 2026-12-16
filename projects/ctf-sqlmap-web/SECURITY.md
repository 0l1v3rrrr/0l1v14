# Security Policy

## Supported versions

This is a pre-1.0 project. Security fixes are made on the current `main` branch.

## Reporting a vulnerability

Please do not open a public issue for a vulnerability that could lead to unsafe execution, scope bypass, SSRF, command injection, or unintended network access.

Use **GitHub Security Advisories** on this repository to report it privately. Include:

- A short description of the issue
- Reproduction steps
- Affected version or commit
- Any suggested fix

## Security model

This project is designed as a local or controlled-network tool:

- It binds to `127.0.0.1` by default.
- Public target hosts need an explicit `ALLOWED_HOSTS` entry.
- Interface access is restricted by a Host allowlist by default.
- Only a fixed subset of sqlmap options is exposed.
- sqlmap is invoked through an argument list, not through a shell.

It is **not** a multi-tenant service. There is no authentication, user isolation, or per-user quota. Do not expose it directly to the internet.

The `authorized` checkbox is a user acknowledgement, not a security boundary. The operator is responsible for having permission to test a target.

## Out of scope

- Vulnerabilities that require the operator to explicitly expose the service to untrusted networks
- Social engineering
- Issues in sqlmap itself (report those to the sqlmap project)
