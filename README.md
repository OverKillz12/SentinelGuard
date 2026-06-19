# SentinelGuard

SentinelGuard is a defensive security toolkit for checking computers and laptops for common signs of compromise. It focuses on read-only evidence collection, suspicious signal detection, baseline comparison, and clean incident response guidance.

This project does not hack, exploit, bypass, or attack systems. It helps owners and administrators inspect their own devices.

## Features

- Windows process, network, startup, service, task, user, and event-log checks
- Cross-platform process and network checks for macOS and Linux where system tools are available
- JSON reports with severity, evidence, and remediation guidance
- Baseline creation and comparison for repeat scans
- Mobile device security checklists for Android and iOS
- Incident response playbooks for home users and small teams

## Quick Start

```powershell
cd "C:\Users\Leo Huang\Desktop\Github\SentinelGuard"
python -m pip install -e .
python -m sentinelguard scan --output reports/latest-report.json
python -m sentinelguard summary reports/latest-report.json
```

Create a trusted baseline:

```powershell
python -m sentinelguard baseline --output reports/baseline.json
```

Compare a later scan against that baseline:

```powershell
python -m sentinelguard scan --baseline reports/baseline.json --output reports/compare-report.json
```

## Important Notes

- Run PowerShell as Administrator for the best Windows visibility.
- A warning is not proof of compromise. Treat findings as leads to investigate.
- The scanner is read-only and does not remove files, kill processes, or change settings.
- For mobile devices, SentinelGuard provides checklists because phones usually require device-specific permissions, MDM, or vendor tools for deep inspection.

## Project Layout

```text
SentinelGuard/
  config/                 Detection rules and trusted paths
  docs/                   Playbooks and mobile checklists
  scripts/                Convenience launchers
  src/sentinelguard/      Main Python package
  tests/                  Basic tests
  reports/                Generated reports
```

## License

MIT
