# LogSentinel AI: System Design & Engineering Architecture

This document outlines the technical architecture, threat modeling methodology, and operational design specifications implemented in **LogSentinel AI**.

---

## 1. System Architecture & Ingestion Pipeline

```mermaid
flowchart TD
    subgraph Data Ingestion
        A[Web Access Logs: Nginx / Apache] --> P[Streaming Ingest / Parser]
        B[Linux Auth Logs: OpenSSH / Syslog] --> P
    end

    subgraph Detection & Threat Classification
        P --> D1[Regex Heuristic Signatures]
        P --> D2[Frequency Threshold Analyzer]
        D1 --> M[MITRE ATT&CK Mapper]
        D2 --> M
    end

    subgraph Triage & Response Engine
        M --> T1[Offline Incident Triage Generator]
        M --> T2[Optional LLM Provider Interface]
        T1 --> R[Automated Remediation Script: UFW / iptables]
        T2 --> R
    end

    subgraph Presentation & Integrations
        R --> UI[Interactive SOC Dashboard - Streamlit]
        R --> CLI[Headless CLI Pipeline - JSON / Markdown]
        R --> Alert[Webhook Integration - Slack / SIEM]
    end
```

---

## 2. Threat Detection Logic & Heuristics

### 2.1 Web Application Attacks
* **SQL Injection (T1190):** Pattern matching against union-based, boolean-based, and error-based injection signatures (`' OR '1'='1`, `UNION SELECT`, `DROP TABLE`). Response status code `500` or `200` elevates severity to `CRITICAL`.
* **Cross-Site Scripting (T1059.007):** Identifies script tag injections, SVG/IMG onerror event handlers, and javascript pseudo-protocols in request URIs.
* **Directory Traversal / Local File Inclusion (T1083):** Detects dot-dot-slash sequence traversals attempting to access sensitive system paths (`/etc/passwd`, `win.ini`).
* **Vulnerability Scanners (T1595.002):** Signature analysis of automated scanners (e.g. `Nikto`, `sqlmap`, `nmap`, `gobuster`).

### 2.2 Host & Authentication Attacks
* **SSH Password Guessing / Brute Force (T1110.001):**
  * Extracts IP addresses associated with `Failed password` authentication log events.
  * Evaluates attempt density: When failures exceed configured threshold (default: 3 within time window), severity is dynamically escalated from `HIGH` to `CRITICAL`.
* **Privilege Escalation Audit (T1548.003):** Tracks sudo executions to detect unauthorized command elevation attempts.

---

## 3. Incident Response Playbook Alignment (NIST SP 800-61 Rev. 2)

LogSentinel follows the standard NIST incident response lifecycle:
1. **Preparation:** Configurable alert thresholds defined in `config.yaml`.
2. **Detection & Analysis:** Automated log ingestion, MITRE ATT&CK tagging, and forensic extraction.
3. **Containment:** Dynamic generation of host-level firewall blocklists (`iptables -A INPUT -s <IP> -j DROP` and `ufw deny from <IP>`).
4. **Post-Incident Activity:** Automated markdown triage report generation for root cause and audit archives.

---

## 4. Scalability & Deployment Architecture

* **Dual-Mode Engine:** Operates as both an interactive dashboard for SOC analysts and a headless CLI utility for automated server logrotate cron jobs.
* **Security & Determinism:** Threat classification, signature matching, and firewall command generation are executed entirely deterministically in Python to prevent hallucination risks.
