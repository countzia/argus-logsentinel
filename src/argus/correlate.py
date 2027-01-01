"""Group related findings into incidents."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta

from argus.config import AppConfig
from argus.models import Finding, Incident, RuleMatch, max_severity
from argus.rules import CorrelationRule, EventRule


def _window(seconds: int) -> timedelta:
    return timedelta(seconds=seconds)


def _event_time(finding: Finding) -> datetime:
    if finding.event.timestamp is not None:
        return finding.event.timestamp
    return datetime.min


def sliding_window_indices(
    times: list[datetime],
    threshold: int,
    window: timedelta,
) -> set[int]:
    """Return indices that sit inside any window containing at least ``threshold`` events."""
    flagged: set[int] = set()
    left = 0
    for right, current in enumerate(times):
        while current - times[left] > window:
            left += 1
        if right - left + 1 >= threshold:
            flagged.update(range(left, right + 1))
    return flagged


def _cluster_by_gap(findings: list[Finding], window: timedelta) -> list[list[Finding]]:
    if not findings:
        return []
    ordered = sorted(findings, key=_event_time)
    clusters: list[list[Finding]] = [[ordered[0]]]
    for finding in ordered[1:]:
        previous = clusters[-1][-1]
        if _event_time(finding) - _event_time(previous) <= window:
            clusters[-1].append(finding)
        else:
            clusters.append([finding])
    return clusters


def _incident_from_findings(
    incident_id: str,
    source_ip: str,
    log_type: str,
    findings: list[Finding],
    extra_matches: list[RuleMatch] | None = None,
) -> Incident:
    matches = [match for finding in findings for match in finding.matches]
    if extra_matches:
        matches.extend(extra_matches)
    rule_ids = sorted({match.rule_id for match in matches})
    mitre = sorted({match.mitre for match in matches})
    severity = max_severity([match.severity for match in matches])
    times = [finding.event.timestamp for finding in findings if finding.event.timestamp]
    start = min(times) if times else None
    end = max(times) if times else None
    titles = sorted({match.title for match in matches})
    summary = f"{source_ip}: {', '.join(titles)} ({len(findings)} events)"
    stored = findings
    if extra_matches and findings:
        # Attach correlation matches to the first finding copy for reporting.
        first = findings[0]
        stored = [
            Finding(event=first.event, matches=[*first.matches, *extra_matches]),
            *findings[1:],
        ]
    return Incident(
        incident_id=incident_id,
        source_ip=source_ip,
        log_type=log_type,
        start=start,
        end=end,
        severity=severity,
        rule_ids=rule_ids,
        mitre=mitre,
        event_count=len(findings),
        summary=summary,
        findings=stored,
    )


def correlate_web(
    findings: list[Finding],
    window_seconds: int,
) -> list[Incident]:
    grouped: dict[str, list[Finding]] = defaultdict(list)
    for finding in findings:
        incident_matches = [match for match in finding.matches if match.event_rule]
        if not incident_matches or not finding.event.source_ip:
            continue
        grouped[finding.event.source_ip].append(Finding(event=finding.event, matches=incident_matches))

    incidents: list[Incident] = []
    counter = 1
    window = _window(window_seconds)
    for source_ip, ip_findings in grouped.items():
        for cluster in _cluster_by_gap(ip_findings, window):
            incidents.append(
                _incident_from_findings(
                    incident_id=f"web-{counter:04d}",
                    source_ip=source_ip,
                    log_type="web",
                    findings=cluster,
                )
            )
            counter += 1
    incidents.sort(key=lambda item: (item.start or datetime.min, item.source_ip))
    return incidents


def _correlation_match(rule: CorrelationRule, evidence: str) -> RuleMatch:
    return RuleMatch(
        rule_id=rule.rule_id,
        title=rule.title,
        severity=rule.severity,
        mitre=rule.mitre,
        evidence=evidence,
        event_rule=True,
    )


def correlate_auth(
    findings: list[Finding],
    correlation_rules: list[CorrelationRule],
    config: AppConfig,
) -> list[Incident]:
    brute_rule = next((rule for rule in correlation_rules if rule.rule_id == "ssh_brute_force"), None)
    follow_rule = next(
        (rule for rule in correlation_rules if rule.rule_id == "ssh_success_after_bruteforce"),
        None,
    )
    if brute_rule is None:
        return []

    threshold = brute_rule.threshold or config.ssh_brute_force.threshold
    window_seconds = brute_rule.window_seconds or config.ssh_brute_force.window_seconds
    window = _window(window_seconds)

    failed_by_ip: dict[str, list[Finding]] = defaultdict(list)
    accepted_by_ip: dict[str, list[Finding]] = defaultdict(list)
    for finding in findings:
        ip = finding.event.source_ip
        if not ip:
            continue
        if any(match.rule_id == brute_rule.source_rule for match in finding.matches):
            failed_by_ip[ip].append(finding)
        if finding.event.action == "accepted_login":
            accepted_by_ip[ip].append(finding)

    incidents: list[Incident] = []
    counter = 1
    for source_ip, failed in failed_by_ip.items():
        ordered = sorted(failed, key=_event_time)
        times = [_event_time(item) for item in ordered]
        flagged = sliding_window_indices(times, threshold, window)
        if not flagged:
            continue
        burst = [ordered[index] for index in sorted(flagged)]
        extra = [
            _correlation_match(
                brute_rule,
                f"{len(burst)} failed logins within {window_seconds}s (threshold {threshold})",
            )
        ]
        burst_end = _event_time(burst[-1])
        if follow_rule is not None:
            follow_window = _window(follow_rule.window_seconds or window_seconds)
            successes = [
                item
                for item in accepted_by_ip.get(source_ip, [])
                if timedelta(0) <= _event_time(item) - burst_end <= follow_window
                or (_event_time(burst[0]) <= _event_time(item) <= burst_end + follow_window)
            ]
            if successes:
                extra.append(
                    _correlation_match(
                        follow_rule,
                        f"Successful login from {source_ip} after a brute-force burst",
                    )
                )
                burst = [*burst, *successes]
        incidents.append(
            _incident_from_findings(
                incident_id=f"auth-{counter:04d}",
                source_ip=source_ip,
                log_type="auth",
                findings=burst,
                extra_matches=extra,
            )
        )
        counter += 1
    incidents.sort(key=lambda item: (item.start or datetime.min, item.source_ip))
    return incidents


def correlate(
    findings: list[Finding],
    event_rules: list[EventRule],
    correlation_rules: list[CorrelationRule],
    config: AppConfig,
) -> list[Incident]:
    del event_rules
    web = [finding for finding in findings if finding.event.log_type == "web"]
    auth = [finding for finding in findings if finding.event.log_type == "auth"]
    incidents = correlate_web(web, config.correlation_window_seconds)
    incidents.extend(correlate_auth(auth, correlation_rules, config))
    incidents.sort(key=lambda item: (item.start or datetime.min, item.incident_id))
    return incidents
