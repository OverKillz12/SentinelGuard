from __future__ import annotations

from sentinelguard.utils import run_command


def collect_processes() -> list[dict[str, str]]:
    code, stdout, _ = run_command(["ps", "axo", "pid,user,comm,args"], timeout=10)
    if code != 0:
        return []
    lines = stdout.splitlines()
    if len(lines) < 2:
        return []
    return [{"raw": line.strip()} for line in lines[1:]]


def collect_network() -> list[dict[str, str]]:
    for args in (["ss", "-tunap"], ["netstat", "-tunap"], ["lsof", "-i", "-P", "-n"]):
        code, stdout, _ = run_command(args, timeout=10)
        if code == 0 and stdout:
            return [{"raw": line.strip()} for line in stdout.splitlines()[1:]]
    return []


def collect_startup_items() -> list[dict[str, str]]:
    items: list[dict[str, str]] = []
    for args in (["systemctl", "list-unit-files", "--type=service"], ["launchctl", "list"]):
        code, stdout, _ = run_command(args, timeout=10)
        if code == 0 and stdout:
            items.extend({"raw": line.strip()} for line in stdout.splitlines()[1:])
            break
    return items


def collect_all() -> dict[str, object]:
    return {
        "processes": collect_processes(),
        "network": collect_network(),
        "startup_items": collect_startup_items(),
        "services": [],
        "scheduled_tasks": [],
        "local_users": [],
        "security_events": [],
    }
