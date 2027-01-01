"""Terminal, JSON, and Markdown reports."""

from __future__ import annotations

import json
from typing import Any

from argus.models import AnalysisResult, Incident, severity_at_least


def result_payload(result: AnalysisResult, min_severity: str) -> dict[str, Any]:
    payload = result.to_dict()
    payload["incidents"] = [
        incident.to_dict() for incident in result.incidents if severity_at_least(incident.severity, min_severity)
    ]
    payload["counts"]["incidents_reported"] = len(payload["incidents"])
    payload["min_severity"] = min_severity
    return payload


def render_json(result: AnalysisResult, min_severity: str) -> str:
    return json.dumps(result_payload(result, min_severity), indent=2, ensure_ascii=False) + "\n"


def _incident_line(incident: Incident) -> str:
    start = incident.start.isoformat(sep=" ") if incident.start else "unknown-time"
    rules = ",".join(incident.rule_ids)
    mitre = ",".join(incident.mitre)
    return (
        f"  {incident.severity.upper():<8} {incident.source_ip:<18} "
        f"{rules:<36} {incident.event_count:>3} events  {mitre}  {start}"
    )


def render_terminal(result: AnalysisResult, min_severity: str, show_blocklist: bool) -> str:
    incidents = [incident for incident in result.incidents if severity_at_least(incident.severity, min_severity)]
    lines = [
        "Argus 0.1.0",
        f"Sources: {', '.join(result.sources) if result.sources else '-'}",
        (
            f"Events: {len(result.events)}  "
            f"parsed: {len(result.events) - result.unparsed}  "
            f"unparsed: {result.unparsed}  "
            f"findings: {len(result.findings)}  "
            f"incidents (>={min_severity}): {len(incidents)}"
        ),
        "",
    ]
    if not incidents:
        lines.append("No incidents at or above the selected severity.")
    else:
        lines.append("Incidents")
        for incident in incidents:
            lines.append(_incident_line(incident))
            lines.append(f"           {incident.summary}")
    if show_blocklist:
        lines.append("")
        lines.append("Block-list suggestions (review before applying; Argus does not change firewall state)")
        if not result.block_suggestions:
            lines.append("  none")
        else:
            for item in result.block_suggestions:
                lines.append(f"  {item.ip:<18} {item.severity:<8} {','.join(item.rule_ids)}")
                lines.append(f"    ufw deny from {item.ip} to any")
    lines.append("")
    return "\n".join(lines)


def render_markdown(result: AnalysisResult, min_severity: str, show_blocklist: bool) -> str:
    incidents = [incident for incident in result.incidents if severity_at_least(incident.severity, min_severity)]
    lines = [
        "# Argus triage report",
        "",
        f"- Sources: {', '.join(result.sources) if result.sources else '-'}",
        f"- Events: {len(result.events)}",
        f"- Parsed: {len(result.events) - result.unparsed}",
        f"- Unparsed: {result.unparsed}",
        f"- Findings: {len(result.findings)}",
        f"- Incidents at or above `{min_severity}`: {len(incidents)}",
        "",
        "## Incidents",
        "",
    ]
    if not incidents:
        lines.append("No incidents at or above the selected severity.")
        lines.append("")
    else:
        lines.append("| Severity | Source IP | Rules | Events | MITRE | Start |")
        lines.append("| --- | --- | --- | ---: | --- | --- |")
        for incident in incidents:
            start = incident.start.isoformat(sep=" ") if incident.start else ""
            lines.append(
                f"| {incident.severity} | `{incident.source_ip}` | "
                f"{', '.join(incident.rule_ids)} | {incident.event_count} | "
                f"{', '.join(incident.mitre)} | {start} |"
            )
        lines.append("")
        for incident in incidents:
            lines.append(f"### {incident.incident_id}: {incident.source_ip}")
            lines.append("")
            lines.append(incident.summary)
            lines.append("")
            for finding in incident.findings:
                rule_ids = ", ".join(finding.rule_ids) if finding.rule_ids else "correlation"
                lines.append(f"- `{finding.event.raw}`  ")
                lines.append(f"  rules: {rule_ids}")
            lines.append("")
    if show_blocklist:
        lines.append("## Block-list suggestions")
        lines.append("")
        lines.append(
            "These addresses are suggestions only. Private, internal, and allowlisted "
            "addresses are omitted. Review each entry before changing firewall state."
        )
        lines.append("")
        if not result.block_suggestions:
            lines.append("None.")
        else:
            for item in result.block_suggestions:
                lines.append(f"- `{item.ip}` ({item.severity}; {', '.join(item.rule_ids)})")
        lines.append("")
    return "\n".join(lines)
