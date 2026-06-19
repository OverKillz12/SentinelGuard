from sentinelguard.models import Finding


def test_finding_serializes_to_dict():
    finding = Finding(
        title="Example",
        severity="low",
        category="test",
        description="Example description",
        evidence={"key": "value"},
        recommendation="Review it.",
    )

    assert finding.as_dict()["title"] == "Example"
    assert finding.as_dict()["evidence"]["key"] == "value"
