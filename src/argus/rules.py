"""Load detection rules from YAML."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from argus.config import default_rules_dir


@dataclass(frozen=True)
class EventRule:
    rule_id: str
    title: str
    log_type: str
    severity: str
    mitre: str
    targets: tuple[str, ...]
    patterns: tuple[re.Pattern[str], ...]
    action: str | None = None
    incident: bool = True


@dataclass(frozen=True)
class CorrelationRule:
    rule_id: str
    title: str
    log_type: str
    severity: str
    mitre: str
    source_rule: str
    threshold: int | None = None
    window_seconds: int | None = None
    follow_on_action: str | None = None


@dataclass
class RuleSet:
    event_rules: list[EventRule] = field(default_factory=list)
    correlation_rules: list[CorrelationRule] = field(default_factory=list)

    def enabled_event_rules(self, disabled: list[str]) -> list[EventRule]:
        blocked = set(disabled)
        return [rule for rule in self.event_rules if rule.rule_id not in blocked]

    def enabled_correlation_rules(self, disabled: list[str]) -> list[CorrelationRule]:
        blocked = set(disabled)
        return [rule for rule in self.correlation_rules if rule.rule_id not in blocked]


def _require(mapping: dict[str, Any], key: str, path: Path) -> Any:
    if key not in mapping:
        raise ValueError(f"Rule in {path} is missing '{key}'")
    return mapping[key]


def _compile_patterns(raw_patterns: list[Any], rule_id: str) -> tuple[re.Pattern[str], ...]:
    compiled: list[re.Pattern[str]] = []
    for pattern in raw_patterns:
        try:
            compiled.append(re.compile(str(pattern)))
        except re.error as exc:
            raise ValueError(f"Invalid regex in rule {rule_id}: {pattern}") from exc
    return tuple(compiled)


def load_rule_file(path: Path) -> tuple[list[EventRule], list[CorrelationRule]]:
    with path.open(encoding="utf-8") as handle:
        loaded = yaml.safe_load(handle) or {}
    if not isinstance(loaded, dict):
        raise ValueError(f"Rule file must be a mapping: {path}")

    event_rules: list[EventRule] = []
    for item in loaded.get("rules") or []:
        if not isinstance(item, dict):
            raise ValueError(f"Each rule in {path} must be a mapping")
        rule_id = str(_require(item, "id", path))
        match = item.get("match") or {}
        action = None
        if isinstance(match, dict) and "action" in match:
            action = str(match["action"])
        patterns = item.get("patterns") or []
        if not isinstance(patterns, list):
            raise ValueError(f"patterns for {rule_id} must be a list")
        targets = item.get("targets") or ["normalized"]
        if not isinstance(targets, list):
            raise ValueError(f"targets for {rule_id} must be a list")
        event_rules.append(
            EventRule(
                rule_id=rule_id,
                title=str(_require(item, "title", path)),
                log_type=str(_require(item, "log_type", path)),
                severity=str(_require(item, "severity", path)),
                mitre=str(_require(item, "mitre", path)),
                targets=tuple(str(target) for target in targets),
                patterns=_compile_patterns(patterns, rule_id),
                action=action,
                incident=bool(item.get("incident", True)),
            )
        )

    correlation_rules: list[CorrelationRule] = []
    for item in loaded.get("correlations") or []:
        if not isinstance(item, dict):
            raise ValueError(f"Each correlation in {path} must be a mapping")
        correlation_rules.append(
            CorrelationRule(
                rule_id=str(_require(item, "id", path)),
                title=str(_require(item, "title", path)),
                log_type=str(_require(item, "log_type", path)),
                severity=str(_require(item, "severity", path)),
                mitre=str(_require(item, "mitre", path)),
                source_rule=str(_require(item, "source_rule", path)),
                threshold=int(item["threshold"]) if "threshold" in item else None,
                window_seconds=int(item["window_seconds"]) if "window_seconds" in item else None,
                follow_on_action=str(item["follow_on_action"]) if "follow_on_action" in item else None,
            )
        )
    return event_rules, correlation_rules


def load_rules(directory: Path | None = None) -> RuleSet:
    rules_dir = directory if directory is not None else default_rules_dir()
    if not rules_dir.is_dir():
        raise FileNotFoundError(f"Rules directory not found: {rules_dir}")
    event_rules: list[EventRule] = []
    correlation_rules: list[CorrelationRule] = []
    for path in sorted(rules_dir.glob("*.yaml")):
        events, correlations = load_rule_file(path)
        event_rules.extend(events)
        correlation_rules.extend(correlations)
    if not event_rules:
        raise ValueError(f"No event rules found in {rules_dir}")
    return RuleSet(event_rules=event_rules, correlation_rules=correlation_rules)
