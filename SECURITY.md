# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 0.1.x   | :white_check_mark: |

## Reporting a Vulnerability

Please report security vulnerabilities privately using GitHub Private Vulnerability Reporting at:

<https://github.com/dhaiiryar/bastion/security/advisories/new>

**Please do not open a public GitHub issue for security vulnerabilities.**

When reporting, please include:

- A clear description of the vulnerability and its potential impact.
- Steps to reproduce or a minimal proof of concept.
- The affected component(s) and version(s).

## Security-Sensitive Scope

The following components are especially security-sensitive:

- `bastiond`: The privileged daemon that manages state and enforces blocks.
- `pam_bastion.so` (`crates/pam`): The Linux PAM module used for Lockdown mode.
- IPC socket permissions and peer authentication (`SO_PEERCRED` / Windows named pipes).
- `bastion-nmh` (`crates/nmh`): The browser native messaging host.
- `extension/`: The browser extension.
- Release and installer signature/checksum verification (`packaging/install.sh`, `SHA256SUMS`, Cosign/GPG).

## Response Timeline

We aim to acknowledge new vulnerability reports within 72 hours and provide an initial assessment or remediation plan within 7 days.
We appreciate responsible disclosure and will coordinate with reporters on fix timelines and public advisories.
