"""
Security Log Parser & Threat Detection Engine
Supports:
- Web Access Logs (Nginx / Apache Combined format)
- Linux Auth / Syslog Logs (SSHD / Sudo format)
"""

import re
import pandas as pd
from typing import Tuple, List, Dict

# Attack Signature Patterns
SQLI_PATTERNS = [
    r"(\%27|\')\s*(OR|AND|HAVING|UNION|SELECT|--|#|/\*)",
    r"\b(UNION\s+(ALL\s+)?SELECT|SELECT\s+.*FROM|DROP\s+TABLE|INSERT\s+INTO|DELETE\s+FROM|UPDATE\s+.*SET)\b",
    r"\b(OR\s+['\"]?1['\"]?\s*=\s*['\"]?1['\"]?)\b",
    r"(\-\-|\%23|#)\s*$"
]

XSS_PATTERNS = [
    r"<script\b[^>]*>(.*?)<\/script>",
    r"(\%3C|\<)(\%2F|\/)*(script|img|iframe|svg|body)(\%3E|\>)",
    r"onerror\s*=",
    r"onload\s*=",
    r"alert\s*\(",
    r"prompt\s*\("
]

PATH_TRAVERSAL_PATTERNS = [
    r"\.\.\/\.\.",
    r"\.\.\\\.\.",
    r"\/etc\/passwd",
    r"windows[\\/]win\.ini",
    r"boot\.ini"
]

SENSITIVE_FILES_PATTERNS = [
    r"\/\.env",
    r"\/config\.json",
    r"\/wp-config\.php",
    r"\/phpmyadmin",
    r"\/wp-admin",
    r"\/wp-login\.php",
    r"\/actuator"
]

SUSPICIOUS_USER_AGENTS = [
    r"sqlmap",
    r"nikto",
    r"nmap",
    r"masscan",
    r"dirbuster",
    r"gobuster",
    r"hydra",
    r"wpscan"
]


def detect_web_attack(request_str: str, user_agent: str, status_code: int) -> Tuple[str, str, str]:
    """
    Evaluates HTTP request and metadata to detect web attacks.
    Returns: (Attack Category, Severity, MITRE ATT&CK Technique)
    """
    req_upper = request_str.upper()
    ua_lower = user_agent.lower()

    # 1. Check Suspicious Scanners
    for pattern in SUSPICIOUS_USER_AGENTS:
        if re.search(pattern, ua_lower):
            return "Security Scanner", "MEDIUM", "T1595 - Active Scanning"

    # 2. Check SQL Injection
    for pattern in SQLI_PATTERNS:
        if re.search(pattern, request_str, re.IGNORECASE):
            severity = "CRITICAL" if status_code in [200, 500] else "HIGH"
            return "SQL Injection (SQLi)", severity, "T1190 - Exploit Public-Facing App"

    # 3. Check XSS
    for pattern in XSS_PATTERNS:
        if re.search(pattern, request_str, re.IGNORECASE):
            return "Cross-Site Scripting (XSS)", "HIGH", "T1059.007 - JavaScript"

    # 4. Check Path Traversal / LFI
    for pattern in PATH_TRAVERSAL_PATTERNS:
        if re.search(pattern, request_str, re.IGNORECASE):
            severity = "CRITICAL" if status_code == 200 else "HIGH"
            return "Directory Traversal / LFI", severity, "T1083 - File & Directory Discovery"

    # 5. Check Sensitive File Probing
    for pattern in SENSITIVE_FILES_PATTERNS:
        if re.search(pattern, request_str, re.IGNORECASE):
            return "Sensitive File Probing", "MEDIUM", "T1595 - Active Scanning"

    # 6. Unauthorized / Forbidden attempts
    if status_code == 401:
        return "Unauthorized Access Attempt", "LOW", "T1078 - Valid Accounts"
    elif status_code == 403:
        return "Forbidden Access Attempt", "LOW", "T1078 - Valid Accounts"
    elif status_code == 500:
        return "Server Error / Potential Exploit", "MEDIUM", "T1190 - Exploit Public-Facing App"

    return "Normal Traffic", "INFO", "N/A"


def parse_web_log(log_text: str) -> pd.DataFrame:
    """
    Parses Nginx/Apache Combined Log Format.
    Example: 192.168.1.1 - - [24/Aug/2026:10:15:32 +0700] "GET /index.html HTTP/1.1" 200 4523 "-" "Mozilla/5.0"
    """
    log_pattern = re.compile(
        r'(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<timestamp>[^\]]+)\]\s+"(?P<request>[^"]*)"\s+(?P<status>\d{3})\s+(?P<size>\S+)\s+"(?P<referrer>[^"]*)"\s+"(?P<user_agent>[^"]*)"'
    )

    records = []
    lines = log_text.strip().splitlines()

    for line in lines:
        line = line.strip()
        if not line:
            continue
        match = log_pattern.match(line)
        if match:
            data = match.groupdict()
            status = int(data['status'])
            req = data['request']
            ua = data['user_agent']

            attack_type, severity, mitre = detect_web_attack(req, ua, status)

            records.append({
                "Timestamp": data['timestamp'],
                "Source IP": data['ip'],
                "Request": req,
                "Status Code": status,
                "Response Size": data['size'],
                "User Agent": ua,
                "Attack Type": attack_type,
                "Severity": severity,
                "MITRE ATT&CK": mitre,
                "Raw Log": line
            })
        else:
            # Fallback simple line regex
            records.append({
                "Timestamp": "Unknown",
                "Source IP": "N/A",
                "Request": line,
                "Status Code": 0,
                "Response Size": "0",
                "User Agent": "N/A",
                "Attack Type": "Unparsed / Unknown",
                "Severity": "INFO",
                "MITRE ATT&CK": "N/A",
                "Raw Log": line
            })

    return pd.DataFrame(records)


def parse_auth_log(log_text: str) -> pd.DataFrame:
    """
    Parses Linux SSH / Auth Syslog format.
    Example: Aug 24 10:05:22 server sshd[1410]: Failed password for invalid user root from 218.92.0.102 port 48212 ssh2
    """
    records = []
    lines = log_text.strip().splitlines()

    # SSH failed password pattern
    failed_pwd_re = re.compile(r'(?P<timestamp>^[A-Za-z]{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+Failed password for (invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\S+)\s+port\s+(?P<port>\d+)')
    # SSH accepted pattern
    accepted_pwd_re = re.compile(r'(?P<timestamp>^[A-Za-z]{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+Accepted (password|publickey) for\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)\s+port\s+(?P<port>\d+)')
    # Sudo pattern
    sudo_re = re.compile(r'(?P<timestamp>^[A-Za-z]{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+\S+\s+sudo\[\d+\]:\s+(?P<user>\S+)\s+:\s+TTY=.*COMMAND=(?P<cmd>.*)')

    for line in lines:
        line = line.strip()
        if not line:
            continue

        failed_match = failed_pwd_re.search(line)
        accepted_match = accepted_pwd_re.search(line)
        sudo_match = sudo_re.search(line)

        if failed_match:
            d = failed_match.groupdict()
            records.append({
                "Timestamp": d['timestamp'],
                "Source IP": d['ip'],
                "Event": f"Failed SSH Login for '{d['user']}'",
                "User": d['user'],
                "Attack Type": "SSH Brute Force Attempt",
                "Severity": "HIGH",
                "MITRE ATT&CK": "T1110.001 - Password Guessing",
                "Raw Log": line
            })
        elif accepted_match:
            d = accepted_match.groupdict()
            records.append({
                "Timestamp": d['timestamp'],
                "Source IP": d['ip'],
                "Event": f"Successful SSH Login for '{d['user']}'",
                "User": d['user'],
                "Attack Type": "Normal Traffic",
                "Severity": "INFO",
                "MITRE ATT&CK": "N/A",
                "Raw Log": line
            })
        elif sudo_match:
            d = sudo_match.groupdict()
            records.append({
                "Timestamp": d['timestamp'],
                "Source IP": "127.0.0.1 (Local)",
                "Event": f"Sudo Execution by '{d['user']}': {d['cmd']}",
                "User": d['user'],
                "Attack Type": "Privilege Escalation Activity",
                "Severity": "LOW",
                "MITRE ATT&CK": "T1548.003 - Sudo and Sudo Caching",
                "Raw Log": line
            })
        else:
            records.append({
                "Timestamp": line[:15] if len(line) >= 15 else "Unknown",
                "Source IP": "N/A",
                "Event": line,
                "User": "N/A",
                "Attack Type": "System Event",
                "Severity": "INFO",
                "MITRE ATT&CK": "N/A",
                "Raw Log": line
            })

    df = pd.DataFrame(records)

    # Brute force frequency threshold detection
    if not df.empty and "Source IP" in df.columns:
        failed_counts = df[df["Attack Type"] == "SSH Brute Force Attempt"]["Source IP"].value_counts()
        for ip, count in failed_counts.items():
            if count >= 3:
                # Elevate to CRITICAL for persistent brute forcers
                df.loc[(df["Source IP"] == ip) & (df["Attack Type"] == "SSH Brute Force Attempt"), "Severity"] = "CRITICAL"
                df.loc[(df["Source IP"] == ip) & (df["Attack Type"] == "SSH Brute Force Attempt"), "Attack Type"] = f"Persistent SSH Brute Force ({count} attempts)"

    return df
