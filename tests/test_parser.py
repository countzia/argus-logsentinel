"""
Unit Tests for LogSentinel AI Threat Detection Engine
Run with: pytest tests/
"""

import os
import sys
import pytest
import pandas as pd

# Add parent directory to path for module discovery
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from log_parser import parse_web_log, parse_auth_log, detect_web_attack


def test_detect_sqli_attack():
    req = "GET /products?id=1' OR '1'='1 HTTP/1.1"
    ua = "sqlmap/1.6"
    attack, severity, mitre = detect_web_attack(req, ua, 500)
    assert "Scanner" in attack or "SQL" in attack
    assert severity in ["HIGH", "CRITICAL", "MEDIUM"]


def test_detect_xss_attack():
    req = "GET /search?q=<script>alert('XSS')</script> HTTP/1.1"
    ua = "Mozilla/5.0"
    attack, severity, mitre = detect_web_attack(req, ua, 200)
    assert "Cross-Site Scripting" in attack
    assert severity == "HIGH"
    assert "T1059.007" in mitre


def test_detect_path_traversal():
    req = "GET /download?file=../../../../etc/passwd HTTP/1.1"
    ua = "curl/7.68.0"
    attack, severity, mitre = detect_web_attack(req, ua, 403)
    assert "Directory Traversal" in attack
    assert "T1083" in mitre


def test_parse_web_log_sample():
    sample_log = '192.168.1.1 - - [24/Aug/2026:10:00:00 +0700] "GET /index.html HTTP/1.1" 200 4523 "-" "Mozilla/5.0"'
    df = parse_web_log(sample_log)
    assert len(df) == 1
    assert df.iloc[0]["Attack Type"] == "Normal Traffic"
    assert df.iloc[0]["Severity"] == "INFO"


def test_parse_auth_ssh_brute_force():
    sample_auth = """
Aug 24 10:05:22 server sshd[1410]: Failed password for invalid user root from 218.92.0.102 port 48212 ssh2
Aug 24 10:05:24 server sshd[1412]: Failed password for invalid user admin from 218.92.0.102 port 48214 ssh2
Aug 24 10:05:26 server sshd[1415]: Failed password for invalid user test from 218.92.0.102 port 48216 ssh2
    """
    df = parse_auth_log(sample_auth)
    assert len(df) == 3
    # 3 attempts should trigger persistent brute force threshold elevation
    assert "CRITICAL" in df["Severity"].values
