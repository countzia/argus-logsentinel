# 🛡️ Argus LogSentinel AI

[![Python Version](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://python.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Version](https://img.shields.io/badge/version-1.2.4-green.svg)](CHANGELOG.md)
[![Docker](https://img.shields.io/badge/docker-ready-blue.svg)](Dockerfile)
[![MITRE ATT&CK](https://img.shields.io/badge/framework-MITRE%20ATT%26CK-red.svg)](https://attack.mitre.org/)

> **An Enterprise-grade Automated Security Log Analysis & Threat Intelligence Triage Utility**  
> Designed for SOC Analysts, Blue Teams, and Incident Responders to accelerate forensic triage, identify web exploits, detect credential attacks, and automate threat containment.

---

## 📑 Overview

**LogSentinel AI** automates the ingestion and threat detection of web server logs (Nginx, Apache) and system authentication logs (Linux OpenSSH, Syslog). It provides deterministic threat classification mapped to the **MITRE ATT&CK Framework**, generates automated host firewall containment scripts, and produces executive incident response reports.

### 🌟 Core Capabilities

* **Dual Engine Architecture:** Operates both as an **Interactive Web Dashboard** (Streamlit) and a **Headless CLI Pipeline** (`cli.py`).
* **Multi-Vector Threat Detection:**
  * **Web Application Attacks:** SQL Injection (SQLi), Reflected XSS, Path Traversal / LFI, and Automated Recon Scanners (Nikto, sqlmap, Gobuster).
  * **Authentication Attacks:** High-frequency SSH Brute Force with dynamic threshold escalation and privilege escalation auditing.
* **MITRE ATT&CK Enterprise Mapping:** Automatically correlates Indicators of Compromise (IOCs) with standardized tactics (T1190, T1110, T1083, T1595).
* **Automated Containment:** Generates ready-to-execute Linux host defense rules (`ufw` and `iptables` rules) targeting malicious IPs.
* **Hybrid AI Triage:** Built-in offline expert heuristics engine with optional Google Gemini LLM provider for dynamic executive briefing generation.
* **Containerized Deployment:** Includes multi-stage `Dockerfile` and `docker-compose.yml` for rapid homelab or cloud VM deployment.

---

## 🏗️ Architecture

```mermaid
flowchart LR
    A[Log Feeds<br/>Web & Auth] --> B[LogSentinel Parser<br/>Regex & Heuristic Rules]
    B --> C[MITRE ATT&CK &<br/>Severity Scoring]
    C --> D[SOC Dashboard<br/>Streamlit UI]
    C --> E[Headless CLI<br/>JSON / Markdown]
    C --> F[Containment Playbook<br/>UFW / iptables Script]
```

---

## 🚀 Quick Start

### Option A: Local Installation

```bash
# 1. Clone repository
git clone https://github.com/your-org/logsentinel-ai.git
cd logsentinel-ai

# 2. Install dependencies
pip install -r requirements.txt

# 3. Launch Web Dashboard
streamlit run app.py
```

Access the operational dashboard at `http://localhost:8501`.

---

### Option B: Docker Deployment

```bash
# Build and start via Docker Compose
docker-compose up -d --build
```

---

## 💻 CLI Usage

LogSentinel includes a standalone CLI utility (`cli.py`) for automated log parsing, CI/CD pipelines, or cron-based batch analysis.

```bash
# Basic Analysis (Auto-detect format)
python cli.py -f sample_logs/web_access.log

# Filter by severity and export Markdown Report
python cli.py -f sample_logs/auth_ssh.log -s HIGH -o reports/ssh_incident.md

# Output structured JSON for SIEM ingestion
python cli.py -f sample_logs/web_access.log --json
```

### CLI Arguments:

| Flag | Argument | Description | Default |
| :--- | :--- | :--- | :--- |
| `-f`, `--file` | `<filepath>` | **Required.** Path to target log file | None |
| `-t`, `--type` | `auto`, `web`, `auth` | Specify log schema format | `auto` |
| `-s`, `--min-severity` | `INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` | Minimum severity threshold to output | `MEDIUM` |
| `-o`, `--output` | `<filepath>` | Export incident report to destination path | None |
| `--json` | Flag | Output structured JSON payload to stdout | False |

---

## ⚙️ Configuration (`config.yaml`)

LogSentinel uses an external configuration file for threshold tuning:

```yaml
detection_engine:
  ssh_brute_force:
    threshold_attempts: 3
    time_window_seconds: 300
    elevate_severity_to: "CRITICAL"

  web_security:
    flag_sql_errors: true
    flag_scanner_user_agents: true
```

---

## 🧪 Automated Testing

Unit tests cover threat signature detection and log parsing accuracy:

```bash
pytest tests/
```

---

## 📖 Documentation & System Design

For deep architectural decisions, threat modeling, and incident response playbooks, refer to:
* [System Design & Architecture Document](docs/SYSTEM_DESIGN.md)
* [Version Changelog](CHANGELOG.md)

---

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
