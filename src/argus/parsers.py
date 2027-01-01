"""Parsers for Nginx/Apache combined logs and OpenSSH authentication logs."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from urllib.parse import urlsplit

from argus.models import Event, LogType

COMBINED_RE = re.compile(
    r"^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "
    r'"(?P<request>(?:\\.|[^"\\])*)" '
    r"(?P<status>\d{3}|-) (?P<size>\S+)"
    r'(?: "(?P<referer>(?:\\.|[^"\\])*)" "(?P<ua>(?:\\.|[^"\\])*)")?'
    r"\s*$"
)

SYSLOG_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}) "
    r"(?P<host>\S+) (?P<proc>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?: (?P<msg>.*)$"
)

ISO_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?) "
    r"(?P<host>\S+) (?P<proc>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?: (?P<msg>.*)$"
)

FAILED_PASSWORD_RE = re.compile(
    r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\S+) port (?P<port>\d+)"
)
ACCEPTED_RE = re.compile(r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)")
INVALID_USER_RE = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>\S+)")
AUTH_FAILURE_RE = re.compile(r"authentication failure;.*\brhost=(?P<ip>\S+)(?:\s+user=(?P<user>\S+))?")
PREAUTH_CLOSE_RE = re.compile(
    r"(?:Connection closed by|Disconnected from)(?: invalid user (?P<user>\S+)|"
    r" authenticating user (?P<auth_user>\S+))? (?P<ip>\S+) port (?P<port>\d+) \[preauth\]"
)
SUDO_RE = re.compile(r"^(?P<user>\S+)\s+:\s+TTY=.*COMMAND=(?P<cmd>.*)$")

WEB_TIME_FORMAT = "%d/%b/%Y:%H:%M:%S %z"
SYSLOG_TIME_FORMAT = "%Y %b %d %H:%M:%S"


def parse_web_timestamp(value: str) -> datetime | None:
    try:
        parsed = datetime.strptime(value, WEB_TIME_FORMAT)
    except ValueError:
        return None
    return parsed.astimezone(UTC).replace(tzinfo=None)


def parse_syslog_timestamp(value: str, year: int) -> datetime | None:
    padded = " ".join(value.split())
    try:
        return datetime.strptime(f"{year} {padded}", SYSLOG_TIME_FORMAT)
    except ValueError:
        return None


def parse_iso_timestamp(value: str) -> datetime | None:
    text = value.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is not None:
        return parsed.astimezone(UTC).replace(tzinfo=None)
    return parsed


def split_request(request: str) -> tuple[str | None, str | None, str | None]:
    parts = request.split()
    if len(parts) < 2:
        return None, request or None, None
    method = parts[0]
    target = parts[1]
    split = urlsplit(target)
    path = split.path or target
    query = split.query or None
    return method, path, query


def parse_web_line(line: str, line_no: int, source_file: str | None = None) -> Event:
    match = COMBINED_RE.match(line)
    if not match:
        return Event(
            line_no=line_no,
            raw=line,
            log_type="web",
            parsed=False,
            source_file=source_file,
        )
    data = match.groupdict()
    status_raw = data["status"]
    status = int(status_raw) if status_raw.isdigit() else None
    request = data["request"]
    method, path, query = split_request(request)
    referer = data.get("referer")
    user_agent = data.get("ua")
    return Event(
        line_no=line_no,
        raw=line,
        log_type="web",
        parsed=True,
        timestamp=parse_web_timestamp(data["time"]),
        source_ip=data["ip"],
        method=method,
        path=path,
        query=query,
        request=request,
        status=status,
        user_agent=None if user_agent in {None, "-"} else user_agent,
        referer=None if referer in {None, "-"} else referer,
        source_file=source_file,
    )


def _auth_action(proc: str, message: str) -> tuple[str, str | None, str | None]:
    proc_name = proc.lower()
    if proc_name.startswith("sudo"):
        sudo_match = SUDO_RE.match(message)
        if sudo_match:
            return "sudo", sudo_match.group("user"), None
        return "sudo", None, None

    failed = FAILED_PASSWORD_RE.search(message)
    if failed:
        return "failed_login", failed.group("user"), failed.group("ip")

    accepted = ACCEPTED_RE.search(message)
    if accepted:
        return "accepted_login", accepted.group("user"), accepted.group("ip")

    auth_failure = AUTH_FAILURE_RE.search(message)
    if auth_failure:
        return "failed_login", auth_failure.group("user"), auth_failure.group("ip")

    invalid = INVALID_USER_RE.search(message)
    if invalid:
        return "invalid_user", invalid.group("user"), invalid.group("ip")

    preauth = PREAUTH_CLOSE_RE.search(message)
    if preauth:
        user = preauth.group("user") or preauth.group("auth_user")
        return "preauth_close", user, preauth.group("ip")

    return "other", None, None


def parse_auth_line(
    line: str,
    line_no: int,
    year: int,
    source_file: str | None = None,
) -> Event:
    iso_match = ISO_RE.match(line)
    syslog_match = SYSLOG_RE.match(line)
    match = iso_match or syslog_match
    if not match:
        return Event(
            line_no=line_no,
            raw=line,
            log_type="auth",
            parsed=False,
            source_file=source_file,
        )
    data = match.groupdict()
    timestamp = parse_iso_timestamp(data["ts"]) if iso_match else parse_syslog_timestamp(data["ts"], year)
    action, user, ip = _auth_action(data["proc"], data["msg"])
    return Event(
        line_no=line_no,
        raw=line,
        log_type="auth",
        parsed=True,
        timestamp=timestamp,
        source_ip=ip,
        action=action,
        user=user,
        message=data["msg"],
        source_file=source_file,
    )


def detect_log_type(sample_lines: list[str]) -> LogType:
    web_hits = 0
    auth_hits = 0
    for line in sample_lines:
        if COMBINED_RE.match(line):
            web_hits += 1
        if SYSLOG_RE.match(line) or ISO_RE.match(line) or "sshd" in line or "sudo:" in line:
            auth_hits += 1
    if auth_hits > web_hits:
        return "auth"
    return "web"


def parse_lines(
    lines: list[str],
    log_type: LogType,
    year: int,
    source_file: str | None = None,
) -> list[Event]:
    events: list[Event] = []
    for index, raw in enumerate(lines, start=1):
        line = raw.rstrip("\n")
        if not line.strip():
            continue
        if log_type == "web":
            events.append(parse_web_line(line, index, source_file))
        else:
            events.append(parse_auth_line(line, index, year, source_file))
    return events
