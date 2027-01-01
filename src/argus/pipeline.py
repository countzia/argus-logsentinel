"""End-to-end analysis of log files or in-memory log text."""

from __future__ import annotations

from pathlib import Path
from typing import cast

from argus.blocklist import suggest_blocks
from argus.config import AppConfig, load_config
from argus.correlate import correlate
from argus.detect import detect_events
from argus.models import AnalysisResult, Event, Incident, LogType, severity_at_least
from argus.parsers import detect_log_type, parse_lines
from argus.rules import RuleSet, load_rules


def read_log_lines(path: Path) -> list[str]:
    return path.read_text(encoding="utf-8", errors="replace").splitlines()


def analyze_lines(
    lines: list[str],
    *,
    log_type: str = "auto",
    source: str = "<memory>",
    config: AppConfig | None = None,
    rules: RuleSet | None = None,
    allowlist: list[str] | None = None,
) -> AnalysisResult:
    cfg = config if config is not None else load_config()
    rule_set = rules if rules is not None else load_rules(cfg.rules_dir)
    nonempty = [line for line in lines if line.strip()]
    resolved_type: LogType = cast(LogType, log_type) if log_type in {"web", "auth"} else detect_log_type(nonempty[:20])
    events = parse_lines(nonempty, resolved_type, cfg.syslog_year, source)
    return analyze_events(
        events,
        sources=[source],
        config=cfg,
        rules=rule_set,
        allowlist=allowlist,
    )


def analyze_events(
    events: list[Event],
    *,
    sources: list[str],
    config: AppConfig,
    rules: RuleSet,
    allowlist: list[str] | None = None,
) -> AnalysisResult:
    event_rules = rules.enabled_event_rules(config.disabled_rules)
    correlation_rules = rules.enabled_correlation_rules(config.disabled_rules)
    findings_all = detect_events(events, event_rules, config.decode_rounds)
    findings = [finding for finding in findings_all if finding.matches]
    incidents = correlate(findings_all, event_rules, correlation_rules, config)
    merged_allowlist = list(config.allowlist)
    if allowlist:
        merged_allowlist.extend(allowlist)
    blocks = suggest_blocks(incidents, merged_allowlist, config.blocklist.min_severity)
    unparsed = sum(1 for event in events if not event.parsed)
    log_types = sorted({event.log_type for event in events if event.log_type is not None})
    return AnalysisResult(
        sources=sources,
        events=events,
        findings=findings,
        incidents=incidents,
        block_suggestions=blocks,
        unparsed=unparsed,
        log_types=log_types,
    )


def analyze_paths(
    paths: list[Path],
    *,
    log_type: str = "auto",
    config: AppConfig | None = None,
    rules: RuleSet | None = None,
    allowlist: list[str] | None = None,
) -> AnalysisResult:
    cfg = config if config is not None else load_config()
    rule_set = rules if rules is not None else load_rules(cfg.rules_dir)
    events: list[Event] = []
    sources: list[str] = []
    for path in paths:
        lines = read_log_lines(path)
        nonempty = [line for line in lines if line.strip()]
        resolved: LogType = cast(LogType, log_type) if log_type in {"web", "auth"} else detect_log_type(nonempty[:20])
        parsed = parse_lines(nonempty, resolved, cfg.syslog_year, str(path))
        events.extend(parsed)
        sources.append(str(path))
    return analyze_events(
        events,
        sources=sources,
        config=cfg,
        rules=rule_set,
        allowlist=allowlist,
    )


def filter_incidents(result: AnalysisResult, min_severity: str) -> list[Incident]:
    return [incident for incident in result.incidents if severity_at_least(incident.severity, min_severity)]
