"""Shared data structures for parsing, detection, and reporting."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal

LogType = Literal["web", "auth"]
Severity = Literal["info", "low", "medium", "high", "critical"]

SEVERITY_ORDER: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def severity_at_least(value: str, minimum: str) -> bool:
    return SEVERITY_ORDER.get(value, 0) >= SEVERITY_ORDER.get(minimum, 0)


def max_severity(values: list[str]) -> str:
    if not values:
        return "info"
    return max(values, key=lambda item: SEVERITY_ORDER.get(item, 0))


@dataclass(frozen=True)
class Event:
    line_no: int
    raw: str
    log_type: LogType | None
    parsed: bool
    timestamp: datetime | None = None
    source_ip: str | None = None
    method: str | None = None
    path: str | None = None
    query: str | None = None
    request: str | None = None
    status: int | None = None
    user_agent: str | None = None
    referer: str | None = None
    action: str | None = None
    user: str | None = None
    message: str | None = None
    source_file: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "line_no": self.line_no,
            "source_file": self.source_file,
            "log_type": self.log_type,
            "parsed": self.parsed,
            "timestamp": self.timestamp.isoformat(sep=" ") if self.timestamp else None,
            "source_ip": self.source_ip,
            "method": self.method,
            "path": self.path,
            "query": self.query,
            "request": self.request,
            "status": self.status,
            "user_agent": self.user_agent,
            "referer": self.referer,
            "action": self.action,
            "user": self.user,
            "message": self.message,
            "raw": self.raw,
        }


@dataclass(frozen=True)
class RuleMatch:
    rule_id: str
    title: str
    severity: str
    mitre: str
    evidence: str
    event_rule: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "mitre": self.mitre,
            "evidence": self.evidence,
        }


@dataclass
class Finding:
    event: Event
    matches: list[RuleMatch] = field(default_factory=list)

    @property
    def severity(self) -> str:
        return max_severity([match.severity for match in self.matches])

    @property
    def rule_ids(self) -> list[str]:
        return [match.rule_id for match in self.matches]

    def to_dict(self) -> dict[str, Any]:
        payload = self.event.to_dict()
        payload["matches"] = [match.to_dict() for match in self.matches]
        payload["severity"] = self.severity if self.matches else "info"
        return payload


@dataclass
class Incident:
    incident_id: str
    source_ip: str
    log_type: str
    start: datetime | None
    end: datetime | None
    severity: str
    rule_ids: list[str]
    mitre: list[str]
    event_count: int
    summary: str
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "source_ip": self.source_ip,
            "log_type": self.log_type,
            "start": self.start.isoformat(sep=" ") if self.start else None,
            "end": self.end.isoformat(sep=" ") if self.end else None,
            "severity": self.severity,
            "rule_ids": self.rule_ids,
            "mitre": self.mitre,
            "event_count": self.event_count,
            "summary": self.summary,
            "events": [finding.to_dict() for finding in self.findings],
        }


@dataclass
class BlockSuggestion:
    ip: str
    severity: str
    rule_ids: list[str]
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "ip": self.ip,
            "severity": self.severity,
            "rule_ids": self.rule_ids,
            "reason": self.reason,
        }


@dataclass
class AnalysisResult:
    sources: list[str]
    events: list[Event]
    findings: list[Finding]
    incidents: list[Incident]
    block_suggestions: list[BlockSuggestion]
    unparsed: int
    log_types: list[LogType]

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "argus",
            "version": "0.1.0",
            "sources": self.sources,
            "log_types": self.log_types,
            "counts": {
                "events": len(self.events),
                "parsed": len(self.events) - self.unparsed,
                "unparsed": self.unparsed,
                "findings": len(self.findings),
                "incidents": len(self.incidents),
            },
            "incidents": [incident.to_dict() for incident in self.incidents],
            "findings": [finding.to_dict() for finding in self.findings],
            "block_suggestions": [item.to_dict() for item in self.block_suggestions],
        }
