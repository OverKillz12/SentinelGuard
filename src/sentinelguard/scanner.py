from __future__ import annotations

import platform
import re
from pathlib import Path
from typing import Any

from sentinelguard.collectors import posix, windows
from sentinelguard.models import Finding, ScanReport
from sentinelguard.utils import CONFIG_DIR, host_profile, load_json


SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def collect_observations() -> dict[str, Any]:
    if platform.system().lower() == "windows":
        return windows.collect_all()
    return posix.collect_all()


def _match_any(value: str, patterns: list[str]) -> str | None:
    lowered = value.lower()
    for pattern in patterns:
        if re.search(pattern.lower(), lowered):
            return pattern
    return None


def analyze(observations: dict[str, Any], baseline: dict[str, Any] | None = None) -> list[Finding]:
    rules = load_json(CONFIG_DIR / "rules.json", {})
    suspicious_process_patterns = rules.get("suspicious_process_patterns", [])
    suspicious_paths = rules.get("suspicious_paths", [])
    risky_ports = set(rules.get("risky_remote_ports", []))
    findings: list[Finding] = []

    for proc in observations.get("processes", []):
        text = " ".join(str(v) for v in proc.values())
        match = _match_any(text, suspicious_process_patterns)
        if match:
            findings.append(
                Finding(
                    title="Suspicious process pattern",
                    severity="medium",
                    category="process",
                    description=f"A running process matched the suspicious pattern '{match}'.",
                    evidence=proc,
                    recommendation="Verify the executable path, publisher, hash, and parent process before taking action.",
                )
            )

    for item_group in ("startup_items", "services", "scheduled_tasks"):
        for item in observations.get(item_group, []):
            text = " ".join(str(v) for v in item.values())
            match = _match_any(text, suspicious_paths)
            if match:
                findings.append(
                    Finding(
                        title=f"Suspicious persistence location in {item_group}",
                        severity="high",
                        category="persistence",
                        description=f"An autorun or service entry references a risky location matching '{match}'.",
                        evidence=item,
                        recommendation="Inspect the file, creation time, signature, and associated account. Disable only after preserving evidence.",
                    )
                )

    for conn in observations.get("network", []):
        remote_port = str(conn.get("RemotePort") or conn.get("remote_port") or "")
        state = str(conn.get("State") or conn.get("state") or "")
        if remote_port.isdigit() and int(remote_port) in risky_ports and state.upper() in {"ESTABLISHED", "SYN_SENT"}:
            findings.append(
                Finding(
                    title="Connection to risky remote administration port",
                    severity="medium",
                    category="network",
                    description=f"A network connection is using remote port {remote_port}.",
                    evidence=conn,
                    recommendation="Confirm whether this remote administration connection is expected and authorized.",
                )
            )

    for user in observations.get("local_users", []):
        if str(user.get("Enabled", "")).lower() == "true" and "admin" in str(user.get("Name", "")).lower():
            findings.append(
                Finding(
                    title="Enabled local administrator-like account",
                    severity="low",
                    category="identity",
                    description="An enabled local account name suggests administrative use.",
                    evidence=user,
                    recommendation="Confirm the account owner, enforce MFA where possible, and review recent logons.",
                )
            )

    for event in observations.get("security_events", []):
        event_id = str(event.get("Id", ""))
        if event_id in {"4720", "4728", "4732"}:
            findings.append(
                Finding(
                    title="Sensitive account or group change event",
                    severity="high",
                    category="identity",
                    description=f"Windows Security event {event_id} can indicate user creation or privilege group changes.",
                    evidence=event,
                    recommendation="Verify the change request, actor account, source workstation, and timestamp.",
                )
            )
        elif event_id == "4625":
            findings.append(
                Finding(
                    title="Recent failed logon event",
                    severity="info",
                    category="identity",
                    description="A failed logon event was found in recent Security logs.",
                    evidence=event,
                    recommendation="Look for repeated failures from the same source or against privileged accounts.",
                )
            )

    if baseline:
        findings.extend(compare_to_baseline(observations, baseline))

    return sorted(findings, key=lambda finding: SEVERITY_ORDER.get(finding.severity, 0), reverse=True)


def compare_to_baseline(observations: dict[str, Any], baseline: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    baseline_observations = baseline.get("observations", baseline)
    for key in ("startup_items", "services", "scheduled_tasks", "local_users"):
        current = {repr(item) for item in observations.get(key, [])}
        previous = {repr(item) for item in baseline_observations.get(key, [])}
        new_items = sorted(current - previous)
        if new_items:
            findings.append(
                Finding(
                    title=f"New {key.replace('_', ' ')} since baseline",
                    severity="medium",
                    category="baseline",
                    description=f"{len(new_items)} new item(s) were not present in the trusted baseline.",
                    evidence={"new_items": new_items[:20], "truncated": len(new_items) > 20},
                    recommendation="Review each new item and confirm it came from an expected installation or configuration change.",
                )
            )
    return findings


def scan(baseline_path: str | Path | None = None) -> ScanReport:
    observations = collect_observations()
    baseline = load_json(baseline_path, None) if baseline_path else None
    return ScanReport(host=host_profile(), observations=observations, findings=analyze(observations, baseline))
