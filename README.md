# Modern Workplace Automation Suite
### Sand Tech Holdings Limited — Modern Workplace Engineer POC

A PowerShell-inspired Python CLI tool simulating enterprise Modern Workplace operations:
**M365/Google Workspace user lifecycle**, **Intune/MDM device compliance enforcement**,
**Entra ID / SCIM provisioning flows**, **zero-touch onboarding**, **offboarding automation**,
and **ITSM request queue visibility** — all backed by CSV data stores and exportable audit logs.

---

## What This Demonstrates

| Capability | How It's Demonstrated |
|---|---|
| Google Workspace user lifecycle (joiners/movers/leavers) | `--action onboard`, `offboard`, `move` |
| MDM device compliance policy enforcement | `--action enrol`, `--report devices` |
| SCIM/SSO provisioning simulation | Onboard workflow (steps 1-2) |
| Zero-touch provisioning | Policy profiles applied on enrolment |
| Offboarding — access revocation + device wipe | `--action offboard` with device recovery |
| ITSM request queue visibility | `--report itsm` |
| Audit trail for all lifecycle events | `--report audit` (CSV-backed) |
| PowerShell-inspired CLI automation | argparse CLI with `--action`, `--report`, `--list` |

---

## Quick Start

```bash
# Clone the repo
git clone https://github.com/nivedithac01/sandtech-modern-workplace-ops-poc.git
cd sandtech-modern-workplace-ops-poc

# Install test deps (main CLI has no external deps)
pip install -r requirements.txt

# Show dashboard summary
python workplace_automation.py

# Onboard a new user with device
python workplace_automation.py --action onboard \
  --user new.hire@sandtech.io \
  --name "New Hire" \
  --department Engineering \
  --device DEV-003

# Offboard a leaver
python workplace_automation.py --action offboard --user carol.white@sandtech.io

# Move a user to a new department
python workplace_automation.py --action move --user bob.jones@sandtech.io --department Finance

# Enrol a device in MDM
python workplace_automation.py --action enrol \
  --device DEV-003 \
  --hostname sandtech-new-macbook \
  --platform macOS \
  --user alice.smith@sandtech.io

# Reports
python workplace_automation.py --report users
python workplace_automation.py --report devices
python workplace_automation.py --report audit
python workplace_automation.py --report itsm

# List resources
python workplace_automation.py --list users
python workplace_automation.py --list devices
python workplace_automation.py --list policies

# Run tests
pytest -q
```

---

## Architecture

```
sandtech-modern-workplace-ops-poc/
├── workplace_automation.py   # Main CLI — all lifecycle and reporting logic
├── requirements.txt          # pytest for testing
├── .gitignore
├── README.md
└── data/                     # Auto-created on first run (gitignored)
    ├── users.csv             # User directory (Google Workspace / Slack / Zoom / Atlassian)
    ├── devices.csv           # Device inventory (MDM compliance, policy profiles)
    ├── audit_log.csv         # Append-only audit trail for all lifecycle actions
    └── compliance_policies.json  # macOS and Windows baseline policy definitions
```

---

## Key Design Decisions

- **No external dependencies** for the core CLI — purely stdlib (argparse, csv, json, pathlib, datetime)
- **CSV-backed data stores** — portable, human-readable, easy to inspect and diff
- **Append-only audit log** — simulates real-world IAM audit trail requirements
- **Policy-driven device compliance** — compliance_policies.json defines per-platform baselines (Zero Trust posture)
- **SCIM/SSO simulation** — onboarding flow explicitly models SCIM provisioning and SAML/OAuth integration steps

---

## Relevance to Sand Tech Modern Workplace Engineer Role

This POC directly demonstrates competency across the core JD requirements:

- **Google Workspace administration** — joiners/movers/leavers lifecycle with group governance
- **Identity and SSO** — SAML/OAuth/SCIM integration simulation in onboarding/offboarding flows
- **Endpoint and MDM** — macOS and Windows device enrolment, zero-touch provisioning, compliance policy enforcement
- **ITSM operations** — request queue visibility, incident tracking, runbook-style CLI workflow
- **Automation** — Python CLI automating repetitive workplace operations tasks end-to-end
- **Remote-first** — all operations are CLI-driven, API-first, audit-logged — designed for distributed teams

---

*Built as a proof-of-concept for the Sand Tech Holdings Limited Modern Workplace Engineer application.*
*GitHub: [nivedithac01/sandtech-modern-workplace-ops-poc](https://github.com/nivedithac01/sandtech-modern-workplace-ops-poc)*
