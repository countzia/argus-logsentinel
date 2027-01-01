"""Command-line interface for Argus."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from argus.config import AppConfig, load_config
from argus.evaluate import evaluate_dataset, macro_average, render_markdown_table, render_text_table
from argus.models import SEVERITY_ORDER, AnalysisResult, severity_at_least
from argus.pipeline import analyze_paths
from argus.report import render_json, render_markdown, render_terminal
from argus.rules import RuleSet, load_rules

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2
EXIT_CONFIG = 3


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="argus",
        description="Triage Nginx/Apache access logs and SSH authentication logs.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    analyze = sub.add_parser("analyze", help="Parse logs, detect attacks, and write a report")
    analyze.add_argument("paths", nargs="+", type=Path, help="Log files to analyse")
    analyze.add_argument("--type", choices=["auto", "web", "auth"], default="auto")
    analyze.add_argument("--config", type=Path, help="YAML configuration file")
    analyze.add_argument("--rules", type=Path, help="Directory of YAML rule files")
    analyze.add_argument(
        "--min-severity",
        choices=sorted(SEVERITY_ORDER, key=lambda item: SEVERITY_ORDER[item]),
        default="low",
    )
    analyze.add_argument("--format", choices=["text", "json", "markdown"], default="text")
    analyze.add_argument("-o", "--output", type=Path, help="Write the primary report to this file")
    analyze.add_argument("--json", type=Path, dest="json_path", help="Also write a JSON report")
    analyze.add_argument("--markdown", type=Path, dest="markdown_path", help="Also write a Markdown report")
    analyze.add_argument(
        "--blocklist",
        action="store_true",
        help="Include block-list suggestions that skip private and allowlisted IPs",
    )
    analyze.add_argument(
        "--allow",
        action="append",
        default=[],
        help="Allowlist IP or CIDR; may be repeated",
    )
    analyze.add_argument(
        "--fail-on",
        choices=sorted(SEVERITY_ORDER, key=lambda item: SEVERITY_ORDER[item]),
        help="Exit 1 when any incident is at or above this severity",
    )
    analyze.add_argument("--year", type=int, help="Year to apply to syslog timestamps")

    evaluate = sub.add_parser("evaluate", help="Score rules against a labelled dataset")
    evaluate.add_argument(
        "data_dir",
        nargs="?",
        type=Path,
        default=Path("data/labelled"),
        help="Directory containing events.jsonl and sessions.jsonl",
    )
    evaluate.add_argument("--config", type=Path)
    evaluate.add_argument("--rules", type=Path)
    evaluate.add_argument("--markdown", action="store_true", help="Print a Markdown table")

    rules_cmd = sub.add_parser("rules", help="List loaded detection rules")
    rules_cmd.add_argument("--rules", type=Path)

    serve = sub.add_parser("serve", help="Run the optional HTTP API")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8080)

    return parser


def _load_runtime(
    config_path: Path | None, rules_path: Path | None, year: int | None = None
) -> tuple[AppConfig, RuleSet]:
    config = load_config(config_path)
    if rules_path is not None:
        config.rules_dir = rules_path
    if year is not None:
        config.syslog_year = year
    rules = load_rules(config.rules_dir)
    return config, rules


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _emit_analyze(args: argparse.Namespace, result: AnalysisResult) -> None:
    if args.format == "json":
        primary = render_json(result, args.min_severity)
    elif args.format == "markdown":
        primary = render_markdown(result, args.min_severity, args.blocklist)
    else:
        primary = render_terminal(result, args.min_severity, args.blocklist)

    if args.output:
        _write(args.output, primary)
    else:
        sys.stdout.write(primary)

    if args.json_path:
        _write(args.json_path, render_json(result, args.min_severity))
    if args.markdown_path:
        _write(args.markdown_path, render_markdown(result, args.min_severity, args.blocklist))


def cmd_analyze(args: argparse.Namespace) -> int:
    missing = [path for path in args.paths if not path.is_file()]
    if missing:
        for path in missing:
            print(f"argus: file not found: {path}", file=sys.stderr)
        return EXIT_USAGE
    try:
        config, rules = _load_runtime(args.config, args.rules, args.year)
    except (OSError, ValueError) as exc:
        print(f"argus: configuration error: {exc}", file=sys.stderr)
        return EXIT_CONFIG

    result = analyze_paths(
        args.paths,
        log_type=args.type,
        config=config,
        rules=rules,
        allowlist=args.allow,
    )
    if result.events and all(not event.parsed for event in result.events):
        print("argus: no parseable log lines found", file=sys.stderr)
        return EXIT_USAGE
    if not result.events:
        print("argus: log file is empty", file=sys.stderr)
        return EXIT_USAGE

    _emit_analyze(args, result)

    if args.fail_on and any(severity_at_least(incident.severity, args.fail_on) for incident in result.incidents):
        return EXIT_FINDINGS
    return EXIT_OK


def cmd_evaluate(args: argparse.Namespace) -> int:
    if not args.data_dir.is_dir():
        print(f"argus: dataset directory not found: {args.data_dir}", file=sys.stderr)
        return EXIT_USAGE
    try:
        config, rules = _load_runtime(args.config, args.rules)
        scores = evaluate_dataset(args.data_dir, config=config, rules=rules)
    except (OSError, ValueError) as exc:
        print(f"argus: evaluation error: {exc}", file=sys.stderr)
        return EXIT_CONFIG
    if args.markdown:
        sys.stdout.write(render_markdown_table(scores))
    else:
        sys.stdout.write(render_text_table(scores))
        averages = macro_average(scores)
        precision = averages["precision"]
        recall = averages["recall"]
        prec_text = "n/a" if precision is None else f"{precision:.2f}"
        rec_text = "n/a" if recall is None else f"{recall:.2f}"
        sys.stdout.write(f"macro precision={prec_text} recall={rec_text}\n")
    return EXIT_OK


def cmd_rules(args: argparse.Namespace) -> int:
    try:
        rules = load_rules(args.rules)
    except (OSError, ValueError) as exc:
        print(f"argus: configuration error: {exc}", file=sys.stderr)
        return EXIT_CONFIG
    for event_rule in rules.event_rules:
        print(
            f"{event_rule.rule_id}\t{event_rule.log_type}\t{event_rule.severity}\t"
            f"{event_rule.mitre}\t{event_rule.title}"
        )
    for correlation_rule in rules.correlation_rules:
        print(
            f"{correlation_rule.rule_id}\t{correlation_rule.log_type}\t"
            f"{correlation_rule.severity}\t{correlation_rule.mitre}\t{correlation_rule.title}"
        )
    return EXIT_OK


def cmd_serve(args: argparse.Namespace) -> int:
    try:
        import uvicorn

        from argus.api import create_app
    except ImportError:
        print(
            "argus: the API extra is not installed. Install with: pip install 'argus-logtriage[api]'",
            file=sys.stderr,
        )
        return EXIT_CONFIG
    uvicorn.run(create_app(), host=args.host, port=args.port, log_level="info")
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "analyze":
        return cmd_analyze(args)
    if args.command == "evaluate":
        return cmd_evaluate(args)
    if args.command == "rules":
        return cmd_rules(args)
    if args.command == "serve":
        return cmd_serve(args)
    parser.error("unknown command")
    return EXIT_USAGE
