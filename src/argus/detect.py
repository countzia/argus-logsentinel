"""Apply event-level rules to parsed log events."""

from __future__ import annotations

from argus.decode import normalize_for_matching
from argus.models import Event, Finding, RuleMatch
from argus.rules import EventRule


def event_fields(event: Event, decode_rounds: int) -> dict[str, str]:
    request = event.request or ""
    path = event.path or ""
    query = event.query or ""
    user_agent = event.user_agent or ""
    message = event.message or ""
    raw = event.raw
    combined = " ".join(part for part in (request, user_agent, message) if part)
    return {
        "raw": raw,
        "request": request,
        "path": path,
        "query": query,
        "user_agent": user_agent,
        "message": message,
        "normalized": normalize_for_matching(combined or raw, rounds=decode_rounds),
        "normalized_request": normalize_for_matching(request, rounds=decode_rounds),
        "normalized_path": normalize_for_matching(path, rounds=decode_rounds),
        "normalized_query": normalize_for_matching(query, rounds=decode_rounds),
        "normalized_user_agent": normalize_for_matching(user_agent, rounds=decode_rounds),
    }


def match_rule(rule: EventRule, event: Event, fields: dict[str, str]) -> RuleMatch | None:
    if event.log_type != rule.log_type or not event.parsed:
        return None
    if rule.action is not None:
        if event.action != rule.action:
            return None
        evidence = event.message or event.raw
        return RuleMatch(
            rule_id=rule.rule_id,
            title=rule.title,
            severity=rule.severity,
            mitre=rule.mitre,
            evidence=evidence[:240],
            event_rule=rule.incident,
        )
    haystacks = [fields.get(target, "") for target in rule.targets]
    for pattern in rule.patterns:
        for haystack in haystacks:
            found = pattern.search(haystack)
            if found:
                return RuleMatch(
                    rule_id=rule.rule_id,
                    title=rule.title,
                    severity=rule.severity,
                    mitre=rule.mitre,
                    evidence=found.group(0)[:240],
                    event_rule=rule.incident,
                )
    return None


def detect_event(event: Event, rules: list[EventRule], decode_rounds: int) -> Finding:
    fields = event_fields(event, decode_rounds)
    matches: list[RuleMatch] = []
    for rule in rules:
        matched = match_rule(rule, event, fields)
        if matched is not None:
            matches.append(matched)
    return Finding(event=event, matches=matches)


def detect_events(events: list[Event], rules: list[EventRule], decode_rounds: int) -> list[Finding]:
    return [detect_event(event, rules, decode_rounds) for event in events]
