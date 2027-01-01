#!/usr/bin/env python3
"""Write the committed labelled sample. Run from the repository root."""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "data" / "labelled"


def web(line_id: str, request: str, ua: str, labels: list[str], status: int = 200, ip: str = "203.0.113.10") -> dict:
    line = f'{ip} - - [24/Aug/2026:10:16:05 +0000] "{request}" {status} 128 "-" "{ua}"'
    return {"id": line_id, "log_type": "web", "line": line, "labels": labels}


def auth(line_id: str, line: str, labels: list[str]) -> dict:
    return {"id": line_id, "log_type": "auth", "line": line, "labels": labels}


EVENTS = [
    web("web-benign-home", "GET /index.html HTTP/1.1", "Mozilla/5.0", []),
    web("web-benign-search-select", "GET /search?q=how+to+select+from+a+list HTTP/1.1", "Mozilla/5.0", []),
    web("web-benign-union-word", "GET /search?q=trade+union+membership HTTP/1.1", "Mozilla/5.0", []),
    web("web-benign-pdf", "GET /files/report..pdf HTTP/1.1", "Mozilla/5.0", []),
    web("web-benign-js", "GET /static/app.js HTTP/1.1", "Mozilla/5.0", []),
    web("web-benign-login-401", "POST /api/login HTTP/1.1", "Mozilla/5.0", [], status=401),
    web("web-benign-403", "GET /admin HTTP/1.1", "Mozilla/5.0", [], status=403),
    web("web-benign-500", "GET /boom HTTP/1.1", "Mozilla/5.0", [], status=500),
    web("web-benign-lt", "GET /search?q=%3C3+cats HTTP/1.1", "Mozilla/5.0", []),
    web(
        "web-benign-or-tutorial",
        "GET /search?q=sql+or+1%3D1+explained HTTP/1.1",
        "Mozilla/5.0",
        [],
    ),
    web("web-benign-dotdot-pdf", "GET /files/v1.2..old/report.pdf HTTP/1.1", "Mozilla/5.0", []),
    web("web-benign-onerror-doc", "GET /docs/onerror=handler HTTP/1.1", "Mozilla/5.0", []),
    web("web-sqli-or", "GET /products?id=1' OR '1'='1 HTTP/1.1", "Mozilla/5.0", ["sqli"], status=500),
    web(
        "web-sqli-sqlmap",
        "GET /products?id=1' OR '1'='1 HTTP/1.1",
        "sqlmap/1.6#stable (https://sqlmap.org)",
        ["sqli", "scanner_ua"],
        status=500,
    ),
    web(
        "web-sqli-union",
        "GET /products?id=1 UNION SELECT null,username,password FROM users-- HTTP/1.1",
        "Mozilla/5.0",
        ["sqli"],
        status=500,
    ),
    web("web-sqli-encoded", "GET /products?id=1%27%20OR%201%3D1-- HTTP/1.1", "Mozilla/5.0", ["sqli"], status=500),
    web(
        "web-sqli-double-encoded",
        "GET /products?id=1%2527%2520OR%25201%253D1-- HTTP/1.1",
        "Mozilla/5.0",
        ["sqli"],
        status=500,
    ),
    web(
        "web-sqli-comment",
        "GET /products?id=1 UN/**/ION SELECT null,password FROM users HTTP/1.1",
        "Mozilla/5.0",
        ["sqli"],
        status=500,
    ),
    web("web-sqli-sleep", "GET /items?id=1;SELECT sleep(5)-- HTTP/1.1", "Mozilla/5.0", ["sqli"]),
    web("web-sqli-quote-comment", "GET /items?id=1'-- HTTP/1.1", "Mozilla/5.0", ["sqli"]),
    web("web-xss-script", "GET /search?q=<script>alert(1)</script> HTTP/1.1", "Mozilla/5.0", ["xss"]),
    web("web-xss-img", "GET /search?q=<img src=x onerror=prompt(1)> HTTP/1.1", "Mozilla/5.0", ["xss"]),
    web("web-xss-encoded", "GET /search?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1", "Mozilla/5.0", ["xss"]),
    web("web-xss-js-uri", "GET /redirect?to=javascript:alert(1) HTTP/1.1", "Mozilla/5.0", ["xss"]),
    web(
        "web-trav-unix",
        "GET /download?file=../../../../etc/passwd HTTP/1.1",
        "curl/7.68.0",
        ["path_traversal"],
        status=403,
    ),
    web(
        "web-trav-windows",
        "GET /view?page=..\\..\\windows\\win.ini HTTP/1.1",
        "curl/7.68.0",
        ["path_traversal"],
        status=403,
    ),
    web(
        "web-trav-encoded",
        "GET /download?file=%2e%2e%2f%2e%2e%2fetc/passwd HTTP/1.1",
        "curl/7.68.0",
        ["path_traversal"],
        status=403,
    ),
    web("web-sens-env", "GET /.env HTTP/1.1", "Mozilla/5.0", ["sensitive_path"], status=403),
    web("web-sens-git", "GET /.git/config HTTP/1.1", "Mozilla/5.0", ["sensitive_path"], status=404),
    web("web-sens-wpconfig", "GET /wp-config.php HTTP/1.1", "Mozilla/5.0", ["sensitive_path"], status=404),
    web("web-sens-pma", "GET /phpmyadmin/index.php HTTP/1.1", "Mozilla/5.0", ["sensitive_path"], status=404),
    web("web-recon-wplogin", "GET /wp-login.php HTTP/1.1", "Mozilla/5.0", ["recon_path"], status=404),
    web("web-recon-wpadmin", "GET /wp-admin/ HTTP/1.1", "Mozilla/5.0", ["recon_path"], status=404),
    web("web-scan-nikto", "GET / HTTP/1.1", "Nikto/2.1.6", ["scanner_ua"]),
    web("web-scan-gobuster", "GET /hidden HTTP/1.1", "gobuster/3.6", ["scanner_ua"], status=404),
    web(
        "web-nikto-env",
        "GET /.env HTTP/1.1",
        "Nikto/2.1.6",
        ["sensitive_path", "scanner_ua"],
        status=403,
    ),
    auth(
        "auth-failed-one",
        "Aug 24 10:11:12 server sshd[1512]: Failed password for root from 194.26.29.11 port 33128 ssh2",
        ["ssh_failed_login"],
    ),
    auth(
        "auth-failed-invalid",
        "Aug 24 10:05:22 server sshd[1410]: Failed password for invalid user root from 218.92.0.102 port 48212 ssh2",
        ["ssh_failed_login"],
    ),
    auth(
        "auth-accepted",
        "Aug 24 10:01:15 server sshd[1243]: Accepted publickey for admin from 192.168.1.50 port 52341 ssh2",
        [],
    ),
    auth(
        "auth-sudo",
        "Aug 24 10:02:01 server sudo[1250]: admin : TTY=pts/0 ; PWD=/home/admin ; USER=root ; COMMAND=/bin/systemctl status nginx",
        [],
    ),
    auth(
        "auth-preauth",
        "Aug 24 10:10:00 server sshd[1500]: Connection closed by 194.26.29.11 port 33120 [preauth]",
        [],
    ),
    auth(
        "auth-iso-failed",
        "2026-08-24T10:11:12+00:00 server sshd[1512]: Failed password for root from 194.26.29.11 port 33128 ssh2",
        ["ssh_failed_login"],
    ),
]


SESSIONS = [
    {
        "id": "ssh-burst",
        "log_type": "auth",
        "labels": ["ssh_brute_force"],
        "lines": [
            f"Aug 24 10:05:{20 + i:02d} server sshd[{1410 + i}]: Failed password for invalid user user{i} from 218.92.0.102 port {48212 + i} ssh2"
            for i in range(6)
        ],
    },
    {
        "id": "ssh-two-failures",
        "log_type": "auth",
        "labels": [],
        "lines": [
            "Aug 24 10:11:12 server sshd[1512]: Failed password for root from 194.26.29.11 port 33128 ssh2",
            "Aug 24 10:11:15 server sshd[1515]: Failed password for root from 194.26.29.11 port 33130 ssh2",
        ],
    },
    {
        "id": "ssh-slow-failures",
        "log_type": "auth",
        "labels": [],
        "lines": [
            "Aug 24 10:00:01 server sshd[1701]: Failed password for root from 203.0.113.90 port 41001 ssh2",
            "Aug 24 10:20:01 server sshd[1702]: Failed password for root from 203.0.113.90 port 41002 ssh2",
            "Aug 24 10:40:01 server sshd[1703]: Failed password for root from 203.0.113.90 port 41003 ssh2",
            "Aug 24 11:00:01 server sshd[1704]: Failed password for root from 203.0.113.90 port 41004 ssh2",
            "Aug 24 11:20:01 server sshd[1705]: Failed password for root from 203.0.113.90 port 41005 ssh2",
            "Aug 24 11:40:01 server sshd[1706]: Failed password for root from 203.0.113.90 port 41006 ssh2",
        ],
    },
    {
        "id": "ssh-success-after",
        "log_type": "auth",
        "labels": ["ssh_brute_force", "ssh_success_after_bruteforce"],
        "lines": [
            *[
                f"Aug 24 10:05:{20 + i:02d} server sshd[{1410 + i}]: Failed password for root from 198.51.100.77 port {50000 + i} ssh2"
                for i in range(5)
            ],
            "Aug 24 10:05:40 server sshd[1500]: Accepted password for root from 198.51.100.77 port 50010 ssh2",
        ],
    },
    {
        "id": "ssh-sudo-and-success",
        "log_type": "auth",
        "labels": [],
        "lines": [
            "Aug 24 10:01:15 server sshd[1243]: Accepted publickey for admin from 192.168.1.50 port 52341 ssh2",
            "Aug 24 10:02:01 server sudo[1250]: admin : TTY=pts/0 ; PWD=/home/admin ; USER=root ; COMMAND=/bin/systemctl status nginx",
        ],
    },
]


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    events_path = OUT / "events.jsonl"
    sessions_path = OUT / "sessions.jsonl"
    with events_path.open("w", encoding="utf-8") as handle:
        for row in EVENTS:
            handle.write(json.dumps(row, ensure_ascii=True) + "\n")
    with sessions_path.open("w", encoding="utf-8") as handle:
        for row in SESSIONS:
            handle.write(json.dumps(row, ensure_ascii=True) + "\n")
    print(f"wrote {events_path} ({len(EVENTS)} events)")
    print(f"wrote {sessions_path} ({len(SESSIONS)} sessions)")


if __name__ == "__main__":
    main()
