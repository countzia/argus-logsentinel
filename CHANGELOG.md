# Changelog

All notable changes to this project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2027-01-01

### Added

- Command-line triage for Nginx/Apache combined access logs and OpenSSH authentication logs.
- YAML detection rules with severity and MITRE ATT&CK technique ids.
- URL decoding and path-separator normalisation before matching.
- Sliding-window SSH brute-force correlation, including a successful login after a burst.
- Terminal, JSON, and Markdown reports.
- Block-list suggestions that skip private, internal, and allowlisted addresses.
- Labelled sample dataset and per-rule precision/recall evaluation.
- Optional FastAPI interface (`argus serve`) behind the `api` extra.
- GitHub Actions workflow for Ruff, mypy, and pytest.
