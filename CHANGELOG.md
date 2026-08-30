# Changelog

All notable changes to **LogSentinel AI** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.2.4] - 2026-08-20
### Added
- Enterprise CLI utility (`cli.py`) supporting `--json`, `--output`, and batch headless execution.
- Externalized configuration engine via `config.yaml`.
- Full Docker & Docker-Compose multi-stage containerization support.
- Pytest automated test suite for CI/CD test pipelines (`tests/test_parser.py`).

### Changed
- Refactored regex patterns to prevent ReDoS on large payloads.
- Enhanced MITRE ATT&CK mapping with sub-technique classification (T1110.001, T1059.007).

## [1.1.0] - 2026-06-15
### Added
- Linux Syslog and OpenSSH authentication log parsing support.
- Adaptive threshold detection for persistent SSH brute force attacks.
- Sudo privilege escalation audit rules.

### Fixed
- Fixed timestamp parsing discrepancies for legacy syslog formats.

## [1.0.0] - 2026-04-02
### Added
- Initial production release of LogSentinel AI Engine.
- Nginx & Apache Combined Log Format parser.
- Heuristic threat detection for SQL Injection, XSS, Directory Traversal, and Automated Vulnerability Scanners.
- Streamlit interactive SOC Analyst Dashboard with Plotly threat distribution metrics.
- Incident Response script generator (Linux UFW & iptables auto-rules).

## [0.1.0-alpha] - 2026-02-10
- Proof of concept log regular expression extractors and heuristic scoring prototype.
