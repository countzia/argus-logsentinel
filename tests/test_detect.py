from __future__ import annotations

from argus.detect import detect_event
from argus.parsers import parse_auth_line, parse_web_line


def _web(request: str, ua: str = "Mozilla/5.0", status: int = 200):
    line = f'203.0.113.10 - - [24/Aug/2026:10:16:05 +0000] "{request}" {status} 10 "-" "{ua}"'
    return parse_web_line(line, 1)


def test_sqli_detected_even_with_sqlmap_ua(rules, config) -> None:
    event = _web("GET /products?id=1' OR '1'='1 HTTP/1.1", "sqlmap/1.6", 500)
    finding = detect_event(event, rules.event_rules, config.decode_rounds)
    assert "sqli" in finding.rule_ids
    assert "scanner_ua" in finding.rule_ids


def test_urlencoded_sqli(rules, config) -> None:
    event = _web("GET /products?id=1%27%20OR%201%3D1-- HTTP/1.1", status=500)
    finding = detect_event(event, rules.event_rules, config.decode_rounds)
    assert finding.rule_ids == ["sqli"]


def test_windows_traversal_with_doubled_backslashes(rules, config) -> None:
    event = _web(r"GET /view?page=..\\..\\windows\\win.ini HTTP/1.1", "curl/7.68.0", 403)
    finding = detect_event(event, rules.event_rules, config.decode_rounds)
    assert "path_traversal" in finding.rule_ids


def test_benign_select_phrase_is_not_sqli(rules, config) -> None:
    event = _web("GET /search?q=how+to+select+from+a+list HTTP/1.1")
    finding = detect_event(event, rules.event_rules, config.decode_rounds)
    assert "sqli" not in finding.rule_ids


def test_status_codes_alone_are_not_attacks(rules, config) -> None:
    for status in (401, 403, 404, 500):
        event = _web("GET /index.html HTTP/1.1", status=status)
        finding = detect_event(event, rules.event_rules, config.decode_rounds)
        assert finding.matches == []


def test_single_failed_login_is_low_and_not_an_incident_rule(rules, config) -> None:
    line = "Aug 24 10:11:12 server sshd[1512]: Failed password for root from 194.26.29.11 port 33128 ssh2"
    event = parse_auth_line(line, 1, year=2026)
    finding = detect_event(event, rules.event_rules, config.decode_rounds)
    assert finding.rule_ids == ["ssh_failed_login"]
    assert finding.matches[0].severity == "low"
    assert finding.matches[0].event_rule is False


def test_sudo_is_not_privilege_escalation(rules, config) -> None:
    line = (
        "Aug 24 10:02:01 server sudo[1250]: admin : TTY=pts/0 ; PWD=/home/admin ; "
        "USER=root ; COMMAND=/bin/systemctl status nginx"
    )
    event = parse_auth_line(line, 1, year=2026)
    finding = detect_event(event, rules.event_rules, config.decode_rounds)
    assert finding.matches == []


def test_accepted_login_is_clean(rules, config) -> None:
    line = "Aug 24 10:01:15 server sshd[1243]: Accepted publickey for admin from 192.168.1.50 port 52341 ssh2"
    event = parse_auth_line(line, 1, year=2026)
    finding = detect_event(event, rules.event_rules, config.decode_rounds)
    assert finding.matches == []
