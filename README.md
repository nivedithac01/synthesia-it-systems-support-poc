# Synthesia IT Systems Support Toolkit

A Python toolkit demonstrating practical IT systems engineering skills relevant to a fast-growing AI video platform company. Covers macOS/endpoint management, Okta SSO/identity lifecycle, Jamf-style device compliance, and SaaS onboarding automation.

## Modules

| File | Description |
|------|-------------|
| `macos_device_manager.py` | MDM enrollment simulation, OS compliance checks, software update push, device decommission, and fleet summary |
| `okta_manager.py` | SCIM-style SSO provisioning/deprovisioning, MFA enrollment, access auditing, and app assignment queries |
| `saas_onboarding.py` | End-to-end onboarding/offboarding across Okta, Google Workspace, Slack, GitHub, and Notion |

## Key Capabilities Demonstrated

- **macOS fleet management** — Jamf-style MDM enrollment, configuration baseline compliance (OS version, FileVault, SIP), software update push, and lifecycle offboarding
- **Okta identity operations** — SAML/SCIM provisioning, MFA enrollment, access audit, and app assignment tracking
- **SaaS onboarding orchestration** — Role/department-based app provisioning across the full tool stack (Google Workspace, Slack, GitHub, Notion, Zoom)
- **Offboarding hygiene** — Complete SaaS access revocation and audit trail generation
- **Python automation** — Clean, testable class-based design suitable for integration with real MDM/identity APIs

## Running the Tests

```bash
pip install -r requirements.txt
python -m pytest tests/ -v
```

## Tech Stack

Python 3.9+ · pytest · No external API dependencies (simulation only)

## Author

Niveditha Cherukuri — [LinkedIn](https://www.linkedin.com/in/niveditha-cherukuri-8440033b5) · [GitHub](https://github.com/nivedithac01)
