from __future__ import annotations

from datetime import datetime, timedelta

from argus.correlate import sliding_window_indices
from argus.pipeline import analyze_lines


def test_sliding_window_requires_threshold_inside_window() -> None:
    start = datetime(2026, 8, 24, 10, 0, 0)
    times = [start + timedelta(seconds=20 * i) for i in range(5)]
    assert sliding_window_indices(times, threshold=5, window=timedelta(seconds=300)) == {
        0,
        1,
        2,
        3,
        4,
    }
    slow = [start + timedelta(minutes=20 * i) for i in range(6)]
    assert sliding_window_indices(slow, threshold=5, window=timedelta(seconds=300)) == set()


def test_bruteforce_needs_count_and_window(config, rules) -> None:
    burst = "\n".join(
        f"Aug 24 10:05:{20 + i:02d} server sshd[{1410 + i}]: Failed password for root "
        f"from 218.92.0.102 port {48212 + i} ssh2"
        for i in range(5)
    )
    result = analyze_lines(burst.splitlines(), log_type="auth", config=config, rules=rules)
    assert any("ssh_brute_force" in incident.rule_ids for incident in result.incidents)

    two = "\n".join(
        [
            "Aug 24 10:11:12 server sshd[1512]: Failed password for root from 194.26.29.11 port 33128 ssh2",
            "Aug 24 10:11:15 server sshd[1515]: Failed password for root from 194.26.29.11 port 33130 ssh2",
        ]
    )
    quiet = analyze_lines(two.splitlines(), log_type="auth", config=config, rules=rules)
    assert quiet.incidents == []


def test_slow_failures_are_not_bruteforce(config, rules) -> None:
    lines = [
        "Aug 24 10:00:01 server sshd[1701]: Failed password for root from 203.0.113.90 port 41001 ssh2",
        "Aug 24 10:20:01 server sshd[1702]: Failed password for root from 203.0.113.90 port 41002 ssh2",
        "Aug 24 10:40:01 server sshd[1703]: Failed password for root from 203.0.113.90 port 41003 ssh2",
        "Aug 24 11:00:01 server sshd[1704]: Failed password for root from 203.0.113.90 port 41004 ssh2",
        "Aug 24 11:20:01 server sshd[1705]: Failed password for root from 203.0.113.90 port 41005 ssh2",
    ]
    result = analyze_lines(lines, log_type="auth", config=config, rules=rules)
    assert result.incidents == []
    assert len(result.findings) == 5


def test_success_after_bruteforce(config, rules) -> None:
    lines = [
        *[
            f"Aug 24 10:05:{20 + i:02d} server sshd[{1410 + i}]: Failed password for root "
            f"from 198.51.100.77 port {50000 + i} ssh2"
            for i in range(5)
        ],
        "Aug 24 10:05:40 server sshd[1500]: Accepted password for root from 198.51.100.77 port 50010 ssh2",
    ]
    result = analyze_lines(lines, log_type="auth", config=config, rules=rules)
    assert len(result.incidents) == 1
    assert "ssh_success_after_bruteforce" in result.incidents[0].rule_ids
    assert result.incidents[0].severity == "critical"
