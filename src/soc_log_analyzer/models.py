from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any


class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


@dataclass(frozen=True)
class AuthEvent:
    line_no: int
    timestamp: datetime
    service: str
    event_kind: str  # failed_login | accepted_login | invalid_user | sudo_failure
    username: str
    source_ip: str | None
    raw: str


@dataclass(frozen=True)
class HttpEvent:
    line_no: int
    timestamp: datetime
    source_ip: str
    method: str
    path: str
    status: int
    user_agent: str
    raw: str


@dataclass(frozen=True)
class EbpfEvent:
    line_no: int
    event_type: str  # EXEC | CONNECT | SENSITIVE_FILE_ACCESS
    pid: int
    uid: int
    comm: str
    arg: str
    raw: str


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    severity: Severity
    mitre_technique: str
    source: str
    evidence_count: int
    summary: str
    samples: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        data["samples"] = list(self.samples)
        return data


@dataclass
class AnalysisReport:
    log_path: str
    log_type: str
    total_lines: int
    parsed_events: int
    findings: list[Finding] = field(default_factory=list)
    iocs: dict[str, list[str]] = field(default_factory=dict)

    def severity_counts(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "log_path": self.log_path,
            "log_type": self.log_type,
            "total_lines": self.total_lines,
            "parsed_events": self.parsed_events,
            "severity_counts": self.severity_counts(),
            "iocs": self.iocs,
            "findings": [f.to_dict() for f in self.findings],
        }
