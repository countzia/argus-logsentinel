#!/usr/bin/env python3
"""
LogSentinel AI - Enterprise CLI Utility
Author: SOC Engineering Team
Version: 1.2.4

Usage:
  python cli.py --file <path-to-log> [--type web|auth] [--min-severity HIGH] [--export report.md]
"""

import argparse
import sys
import os
import json
import pandas as pd
from log_parser import parse_web_log, parse_auth_log
from ai_analyzer import generate_offline_triage


def auto_detect_log_type(filepath: str) -> str:
    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        first_lines = [f.readline() for _ in range(5)]
    combined = " ".join(first_lines)
    if "sshd[" in combined or "sudo:" in combined:
        return "auth"
    return "web"


def main():
    parser = argparse.ArgumentParser(
        description="LogSentinel AI: Automated SOC Log Triage & Threat Intelligence CLI Engine",
        formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("-f", "--file", required=True, help="Path to input log file (.log, .txt)")
    parser.add_argument("-t", "--type", choices=["auto", "web", "auth"], default="auto", help="Log format type (default: auto)")
    parser.add_argument("-s", "--min-severity", choices=["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"], default="MEDIUM", help="Minimum severity to display (default: MEDIUM)")
    parser.add_argument("-o", "--output", help="Save triage report to output file (.md, .json, .txt)")
    parser.add_argument("--json", action="store_true", help="Print output in JSON format")

    args = parser.parse_args()

    if not os.path.exists(args.file):
        print(f"[!] Error: File not found: {args.file}", file=sys.stderr)
        sys.exit(1)

    log_type = args.type
    if log_type == "auto":
        log_type = auto_detect_log_type(args.file)

    with open(args.file, "r", encoding="utf-8", errors="ignore") as f:
        content = f.read()

    if not content.strip():
        print("[!] Error: Log file is empty.", file=sys.stderr)
        sys.exit(1)

    if log_type == "web":
        df = parse_web_log(content)
    else:
        df = parse_auth_log(content)

    triage_result = generate_offline_triage(df, log_type)
    
    # Filter by minimum severity
    severity_weights = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
    min_weight = severity_weights.get(args.min_severity, 2)
    filtered_df = df[df["Severity"].map(lambda x: severity_weights.get(x, 0)) >= min_weight]

    if args.json:
        output_payload = {
            "metadata": {
                "engine": "LogSentinel AI",
                "version": "1.2.4",
                "target_file": args.file,
                "log_type": log_type,
                "total_events": len(df),
                "threat_events": len(filtered_df),
                "overall_severity": triage_result["overall_severity"]
            },
            "top_malicious_ips": triage_result["top_ips"],
            "mitre_techniques": triage_result["mitre_techniques"],
            "detected_threats": filtered_df.to_dict(orient="records")
        }
        json_output = json.dumps(output_payload, indent=2, ensure_ascii=False)
        print(json_output)
        if args.output:
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(json_output)
            print(f"[+] JSON report saved to: {args.output}")
    else:
        print(f"\n=======================================================")
        print(f"  LOGSENTINEL AI: INCIDENT TRIAGE REPORT (v1.2.4)")
        print(f"=======================================================")
        print(f"[*] Target: {args.file} ({log_type.upper()} Log)")
        print(f"[*] Total Events: {len(df)} | Threat Alerts ({args.min_severity}+): {len(filtered_df)}")
        print(f"[*] Incident Status: {triage_result['overall_severity']}\n")
        
        print(triage_result["summary"])
        print("\n[*] Automated Remediation Script:")
        print(triage_result["remediation_commands"])

        if args.output:
            os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
            report_text = f"# LogSentinel Incident Report\nTarget: {args.file}\nType: {log_type.upper()}\n\n" + triage_result["summary"] + "\n\n## Remediation Commands:\n" + triage_result["remediation_commands"]
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(report_text)
            print(f"\n[+] Triage report exported to: {args.output}")


if __name__ == "__main__":
    main()
