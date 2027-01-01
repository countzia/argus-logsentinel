from __future__ import annotations

from argus.parsers import detect_log_type, parse_auth_line, parse_web_line


def test_parse_combined_line() -> None:
    line = (
        '192.168.1.105 - - [24/Aug/2026:10:15:32 +0000] "GET /index.html HTTP/1.1" '
        '200 4523 "https://example.com/" "Mozilla/5.0"'
    )
    event = parse_web_line(line, 1)
    assert event.parsed
    assert event.source_ip == "192.168.1.105"
    assert event.method == "GET"
    assert event.path == "/index.html"
    assert event.status == 200
    assert event.user_agent == "Mozilla/5.0"
    assert event.timestamp is not None


def test_parse_combined_query() -> None:
    line = '203.0.113.45 - - [24/Aug/2026:10:16:05 +0000] "GET /products?id=1 HTTP/1.1" 200 10 "-" "Mozilla/5.0"'
    event = parse_web_line(line, 1)
    assert event.path == "/products"
    assert event.query == "id=1"


def test_unparsed_web_line() -> None:
    event = parse_web_line("not a log line", 1)
    assert not event.parsed


def test_parse_ssh_failed_password() -> None:
    line = "Aug 24 10:05:22 server sshd[1410]: Failed password for invalid user root from 218.92.0.102 port 48212 ssh2"
    event = parse_auth_line(line, 1, year=2026)
    assert event.parsed
    assert event.action == "failed_login"
    assert event.user == "root"
    assert event.source_ip == "218.92.0.102"


def test_parse_sudo_is_not_failed_login() -> None:
    line = (
        "Aug 24 10:02:01 server sudo[1250]: admin : TTY=pts/0 ; PWD=/home/admin ; "
        "USER=root ; COMMAND=/bin/systemctl status nginx"
    )
    event = parse_auth_line(line, 1, year=2026)
    assert event.action == "sudo"
    assert event.user == "admin"


def test_detect_log_type() -> None:
    web = ['192.168.1.1 - - [24/Aug/2026:10:15:32 +0000] "GET / HTTP/1.1" 200 1 "-" "Mozilla/5.0"']
    auth = ["Aug 24 10:05:22 server sshd[1410]: Failed password for root from 1.2.3.4 port 22 ssh2"]
    assert detect_log_type(web) == "web"
    assert detect_log_type(auth) == "auth"
