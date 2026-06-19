from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass(slots=True)
class Finding:
    title: str
    severity: str
    category: str
    description: str
    evidence: dict[str, Any] = field(default_factory=dict)
    recommendation: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "title": self.title,
            "severity": self.severity,
            "category": self.category,
            "description": self.description,
            "evidence": self.evidence,
            "recommendation": self.recommendation,
        }


@dataclass(slots=True)
class ScanReport:
    host: dict[str, Any]
    observations: dict[str, Any]
    findings: list[Finding]
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def as_dict(self) -> dict[str, Any]:
        return {
            "created_at": self.created_at,
            "host": self.host,
            "observations": self.observations,
            "findings": [finding.as_dict() for finding in self.findings],
            "finding_count": len(self.findings),
        }
