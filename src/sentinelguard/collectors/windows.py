from __future__ import annotations

import csv
import io
import json
from typing import Any

from sentinelguard.utils import run_command


def _csv_command(args: list[str]) -> list[dict[str, str]]:
    code, stdout, _ = run_command(args)
    if code != 0 or not stdout:
        return []
    reader = csv.DictReader(io.StringIO(stdout))
    return [dict(row) for row in reader]


def _powershell_json(script: str) -> Any:
    code, stdout, _ = run_command(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
        timeout=20,
    )
    if code != 0 or not stdout:
        return []
    try:
        return json.loads(stdout)
    except json.JSONDecodeError:
        return []


def collect_processes() -> list[dict[str, str]]:
    return _csv_command(["tasklist", "/v", "/fo", "csv"])


def collect_network() -> list[dict[str, Any]]:
    script = (
        "Get-NetTCPConnection -ErrorAction SilentlyContinue | "
        "Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,State,OwningProcess | "
        "ConvertTo-Json -Depth 3"
    )
    data = _powershell_json(script)
    if isinstance(data, dict):
        return [data]
    return data if isinstance(data, list) else []


def collect_startup_items() -> list[dict[str, Any]]:
    script = (
        "$paths = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',"
        "'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run';"
        "$items = foreach ($p in $paths) { "
        "Get-ItemProperty -Path $p -ErrorAction SilentlyContinue | "
        "Select-Object @{Name='Path';Expression={$p}},* };"
        "$items | ConvertTo-Json -Depth 4"
    )
    data = _powershell_json(script)
    if isinstance(data, dict):
        return [data]
    return data if isinstance(data, list) else []


def collect_services() -> list[dict[str, Any]]:
    script = (
        "Get-CimInstance Win32_Service | "
        "Select-Object Name,DisplayName,State,StartMode,PathName | "
        "ConvertTo-Json -Depth 3"
    )
    data = _powershell_json(script)
    if isinstance(data, dict):
        return [data]
    return data if isinstance(data, list) else []


def collect_scheduled_tasks() -> list[dict[str, Any]]:
    script = (
        "Get-ScheduledTask -ErrorAction SilentlyContinue | "
        "Select-Object TaskName,TaskPath,State,Author | "
        "ConvertTo-Json -Depth 3"
    )
    data = _powershell_json(script)
    if isinstance(data, dict):
        return [data]
    return data if isinstance(data, list) else []


def collect_local_users() -> list[dict[str, Any]]:
    script = (
        "Get-LocalUser -ErrorAction SilentlyContinue | "
        "Select-Object Name,Enabled,LastLogon,PasswordRequired,UserMayChangePassword | "
        "ConvertTo-Json -Depth 3"
    )
    data = _powershell_json(script)
    if isinstance(data, dict):
        return [data]
    return data if isinstance(data, list) else []


def collect_security_events() -> list[dict[str, Any]]:
    script = (
        "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625,4720,4728,4732} "
        "-MaxEvents 50 -ErrorAction SilentlyContinue | "
        "Select-Object TimeCreated,Id,ProviderName,Message | ConvertTo-Json -Depth 4"
    )
    data = _powershell_json(script)
    if isinstance(data, dict):
        return [data]
    return data if isinstance(data, list) else []


def collect_all() -> dict[str, Any]:
    return {
        "processes": collect_processes(),
        "network": collect_network(),
        "startup_items": collect_startup_items(),
        "services": collect_services(),
        "scheduled_tasks": collect_scheduled_tasks(),
        "local_users": collect_local_users(),
        "security_events": collect_security_events(),
    }
