from sentinelguard.scanner import analyze


def test_analyze_flags_suspicious_process():
    findings = analyze(
        {
            "processes": [{"Image Name": "powershell.exe", "Window Title": "powershell -enc abc"}],
            "network": [],
            "startup_items": [],
            "services": [],
            "scheduled_tasks": [],
            "local_users": [],
            "security_events": [],
        }
    )

    assert any(finding.category == "process" for finding in findings)
