# Security Policy

## Supported Versions

Security updates are applied to the latest commit on the `main` branch of `serverless-perimeter-threat-quarantine`.

| Branch / Version | Supported |
| --- | --- |
| `main` (latest) | Yes |
| Older commits | No |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Instead, report vulnerabilities privately via either:

1. **GitHub Private Vulnerability Reporting** (`Security` tab → `Report a vulnerability`), or
2. Email **rohitreddy637@gmail.com** with subject `[SECURITY] serverless-perimeter-threat-quarantine: <brief summary>`.

Please include:
- A clear description of the vulnerability and affected component/file
- Steps to reproduce or a proof-of-concept
- Potential impact and any suggested remediation

### Response Timeline

- **Acknowledgment:** within 48 hours
- **Initial triage & severity assessment:** within 5 business days
- **Fix & coordinated disclosure:** prioritized based on severity; reporters are credited unless anonymity is requested.

## Automated Security Controls

This repository runs automated GitHub Actions security checks on every pull request and on a weekly schedule:
- **CodeQL** static analysis
- **Trivy** filesystem, Dockerfile, and Infrastructure-as-Code misconfiguration scanning
- **Gitleaks** secret detection
- **Dependency Review** & **Dependabot** automated updates
