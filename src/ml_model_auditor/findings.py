"""Finding and severity types shared across analyzers."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls[value.strip().upper()]
        except KeyError as exc:
            choices = ", ".join(s.name.lower() for s in cls)
            raise ValueError(f"unknown severity {value!r} (choose from {choices})") from exc

    def __str__(self) -> str:
        return self.name.lower()


# Static mapping for SARIF security-severity.
SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.1",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "1.0",
}


@dataclass
class Finding:
    rule: str
    severity: Severity
    message: str
    path: str
    detail: str = ""
    member: str | None = None  # entry inside an archive (e.g. archive/data.pkl)
    remediation: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule,
            "severity": str(self.severity),
            "message": self.message,
            "path": self.path,
            "member": self.member,
            "detail": self.detail,
            "remediation": self.remediation,
        }


@dataclass
class FileReport:
    path: str
    format: str = "unknown"
    findings: list[Finding] = field(default_factory=list)
    error: str | None = None

    @property
    def severity(self) -> Severity:
        return max((f.severity for f in self.findings), default=Severity.INFO)

    @property
    def verdict(self) -> str:
        if self.error:
            return "error"
        sev = self.severity
        if sev >= Severity.HIGH:
            return "dangerous"
        if sev >= Severity.LOW:
            return "suspicious"
        return "safe"

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "format": self.format,
            "verdict": self.verdict,
            "severity": str(self.severity),
            "error": self.error,
            "findings": [f.to_dict() for f in self.findings],
        }
