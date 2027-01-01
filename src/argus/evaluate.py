"""Measure per-rule precision and recall on a labelled dataset."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

from argus.config import AppConfig, load_config
from argus.correlate import correlate
from argus.detect import detect_events
from argus.models import Event, LogType
from argus.parsers import parse_lines
from argus.rules import RuleSet, load_rules


@dataclass
class RuleScore:
    rule_id: str
    level: str
    true_positive: int = 0
    false_positive: int = 0
    false_negative: int = 0
    true_negative: int = 0

    @property
    def precision(self) -> float | None:
        denom = self.true_positive + self.false_positive
        if denom == 0:
            return None
        return self.true_positive / denom

    @property
    def recall(self) -> float | None:
        denom = self.true_positive + self.false_negative
        if denom == 0:
            return None
        return self.true_positive / denom

    @property
    def f1(self) -> float | None:
        precision = self.precision
        recall = self.recall
        if precision is None or recall is None or precision + recall == 0:
            return None
        return 2 * precision * recall / (precision + recall)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "level": self.level,
            "tp": self.true_positive,
            "fp": self.false_positive,
            "fn": self.false_negative,
            "tn": self.true_negative,
            "precision": self.precision,
            "recall": self.recall,
            "f1": self.f1,
            "support": self.true_positive + self.false_negative,
        }


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open(encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, start=1):
            text = line.strip()
            if not text:
                continue
            loaded = json.loads(text)
            if not isinstance(loaded, dict):
                raise ValueError(f"{path}:{line_no} must be a JSON object")
            rows.append(loaded)
    return rows


def _predicted_event_rules(event: Event, rules: RuleSet, config: AppConfig) -> set[str]:
    findings = detect_events([event], rules.enabled_event_rules(config.disabled_rules), config.decode_rounds)
    return {match.rule_id for finding in findings for match in finding.matches}


def _predicted_session_rules(
    lines: list[str],
    log_type: str,
    rules: RuleSet,
    config: AppConfig,
) -> set[str]:
    events = parse_lines(lines, cast(LogType, log_type), config.syslog_year, "<session>")
    event_rules = rules.enabled_event_rules(config.disabled_rules)
    correlation_rules = rules.enabled_correlation_rules(config.disabled_rules)
    findings = detect_events(events, event_rules, config.decode_rounds)
    incidents = correlate(findings, event_rules, correlation_rules, config)
    predicted: set[str] = set()
    for incident in incidents:
        predicted.update(incident.rule_ids)
    return predicted


def _update_scores(
    scores: dict[str, RuleScore],
    universe: set[str],
    predicted: set[str],
    labelled: set[str],
    level: str,
) -> None:
    for rule_id in universe:
        score = scores.setdefault(rule_id, RuleScore(rule_id=rule_id, level=level))
        in_pred = rule_id in predicted
        in_label = rule_id in labelled
        if in_pred and in_label:
            score.true_positive += 1
        elif in_pred and not in_label:
            score.false_positive += 1
        elif not in_pred and in_label:
            score.false_negative += 1
        else:
            score.true_negative += 1


def evaluate_dataset(
    data_dir: Path,
    config: AppConfig | None = None,
    rules: RuleSet | None = None,
) -> list[RuleScore]:
    cfg = config if config is not None else load_config()
    rule_set = rules if rules is not None else load_rules(cfg.rules_dir)
    events_path = data_dir / "events.jsonl"
    sessions_path = data_dir / "sessions.jsonl"
    if not events_path.is_file():
        raise FileNotFoundError(f"Missing labelled events file: {events_path}")

    event_rule_ids = {rule.rule_id for rule in rule_set.event_rules}
    correlation_ids = {rule.rule_id for rule in rule_set.correlation_rules}
    scores: dict[str, RuleScore] = {}

    for row in _load_jsonl(events_path):
        log_type = str(row["log_type"])
        line = str(row["line"])
        labels = {str(item) for item in row.get("labels") or []}
        parsed = parse_lines([line], cast(LogType, log_type), cfg.syslog_year, str(row.get("id", "")))
        if not parsed:
            predicted: set[str] = set()
        else:
            predicted = _predicted_event_rules(parsed[0], rule_set, cfg)
        _update_scores(scores, event_rule_ids, predicted, labels, "event")

    if sessions_path.is_file():
        for row in _load_jsonl(sessions_path):
            log_type = str(row["log_type"])
            lines = [str(item) for item in row.get("lines") or []]
            labels = {str(item) for item in row.get("labels") or []}
            predicted = _predicted_session_rules(lines, log_type, rule_set, cfg)
            session_universe = correlation_ids | {rule.rule_id for rule in rule_set.event_rules if rule.incident}
            # Session labels are correlation-focused; still score correlation rules strictly.
            _update_scores(scores, correlation_ids, predicted & correlation_ids, labels, "session")
            del session_universe

    return [scores[key] for key in sorted(scores)]


def format_score(value: float | None) -> str:
    if value is None:
        return "n/a"
    return f"{value:.2f}"


def render_markdown_table(scores: list[RuleScore]) -> str:
    lines = [
        "| Rule | Level | Support | TP | FP | FN | Precision | Recall | F1 |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for score in scores:
        support = score.true_positive + score.false_negative
        lines.append(
            f"| `{score.rule_id}` | {score.level} | {support} | {score.true_positive} | "
            f"{score.false_positive} | {score.false_negative} | {format_score(score.precision)} | "
            f"{format_score(score.recall)} | {format_score(score.f1)} |"
        )
    return "\n".join(lines) + "\n"


def render_text_table(scores: list[RuleScore]) -> str:
    header = f"{'rule':<32} {'level':<8} {'sup':>4} {'tp':>4} {'fp':>4} {'fn':>4} {'prec':>6} {'rec':>6} {'f1':>6}"
    rows = [header, "-" * len(header)]
    for score in scores:
        support = score.true_positive + score.false_negative
        rows.append(
            f"{score.rule_id:<32} {score.level:<8} {support:>4} {score.true_positive:>4} "
            f"{score.false_positive:>4} {score.false_negative:>4} "
            f"{format_score(score.precision):>6} {format_score(score.recall):>6} "
            f"{format_score(score.f1):>6}"
        )
    return "\n".join(rows) + "\n"


def macro_average(scores: list[RuleScore]) -> dict[str, float | None]:
    precisions = [score.precision for score in scores if score.precision is not None]
    recalls = [score.recall for score in scores if score.recall is not None]
    return {
        "precision": sum(precisions) / len(precisions) if precisions else None,
        "recall": sum(recalls) / len(recalls) if recalls else None,
    }
