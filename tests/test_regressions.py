"""Regressions for detection mistakes that a first-pass parser often makes."""

from __future__ import annotations

from pathlib import Path

from argus.pipeline import analyze_paths


def test_sample_web_regressions(repo_root: Path, config, rules) -> None:
    result = analyze_paths(
        [repo_root / "sample_logs" / "web_access.log"],
        log_type="web",
        config=config,
        rules=rules,
    )
    by_ip = {incident.source_ip: incident for incident in result.incidents}

    sqlmap = by_ip["203.0.113.45"]
    assert "sqli" in sqlmap.rule_ids
    assert "scanner_ua" in sqlmap.rule_ids
    encoded = [finding for finding in sqlmap.findings if finding.event.request and "%27" in finding.event.request]
    assert encoded
    assert "sqli" in encoded[0].rule_ids

    traversal = by_ip["45.33.32.156"]
    windows = [
        finding for finding in traversal.findings if finding.event.request and "win.ini" in finding.event.request
    ]
    assert windows
    assert "path_traversal" in windows[0].rule_ids

    suggested = {item.ip for item in result.block_suggestions}
    assert "192.168.1.105" not in suggested
    assert "192.168.1.150" not in suggested


def test_sample_auth_regressions(repo_root: Path, config, rules) -> None:
    result = analyze_paths(
        [repo_root / "sample_logs" / "auth.log"],
        log_type="auth",
        config=config,
        rules=rules,
    )
    brute_ips = {incident.source_ip for incident in result.incidents if "ssh_brute_force" in incident.rule_ids}
    assert "218.92.0.102" in brute_ips
    assert "194.26.29.11" not in brute_ips
    assert "203.0.113.90" not in brute_ips
    sudo_findings = [finding for finding in result.findings if finding.event.action == "sudo"]
    assert sudo_findings == []
