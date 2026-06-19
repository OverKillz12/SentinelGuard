from __future__ import annotations

from pathlib import Path

from sentinelguard.models import ScanReport
from sentinelguard.utils import load_json, write_json


def save_report(report: ScanReport, output_path: str | Path) -> None:
    write_json(output_path, report.as_dict())


def print_summary(report_path: str | Path) -> str:
    data = load_json(report_path, {})
    findings = data.get("findings", [])
    counts: dict[str, int] = {}
    for finding in findings:
        severity = finding.get("severity", "unknown")
        counts[severity] = counts.get(severity, 0) + 1

    lines = [
        f"Report: {report_path}",
        f"Host: {data.get('host', {}).get('hostname', 'unknown')}",
        f"Created: {data.get('created_at', 'unknown')}",
        f"Findings: {len(findings)}",
    ]
    for severity in ("critical", "high", "medium", "low", "info"):
        if severity in counts:
            lines.append(f"  {severity}: {counts[severity]}")
    if findings:
        lines.append("")
        lines.append("Top findings:")
        for finding in findings[:8]:
            lines.append(f"- [{finding.get('severity')}] {finding.get('title')}: {finding.get('description')}")
    return "\n".join(lines)
