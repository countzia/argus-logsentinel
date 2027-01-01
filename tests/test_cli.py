from __future__ import annotations

import json
from pathlib import Path

from argus.cli import EXIT_FINDINGS, EXIT_OK, EXIT_USAGE, main


def test_analyze_sample_web(repo_root: Path, capsys) -> None:
    code = main(["analyze", str(repo_root / "sample_logs" / "web_access.log"), "--blocklist"])
    captured = capsys.readouterr()
    assert code == EXIT_OK
    assert "Incidents" in captured.out
    assert "sqli" in captured.out
    assert "192.168.1.105" not in captured.out.split("Block-list suggestions")[-1]


def test_json_and_markdown_outputs(repo_root: Path, tmp_path: Path) -> None:
    json_path = tmp_path / "out.json"
    md_path = tmp_path / "out.md"
    code = main(
        [
            "analyze",
            str(repo_root / "sample_logs" / "auth.log"),
            "--format",
            "json",
            "-o",
            str(json_path),
            "--markdown",
            str(md_path),
        ]
    )
    assert code == EXIT_OK
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    assert payload["tool"] == "argus"
    assert any("ssh_brute_force" in item["rule_ids"] for item in payload["incidents"])
    markdown = md_path.read_text(encoding="utf-8")
    assert markdown.startswith("# Argus triage report")


def test_missing_file_exit_code() -> None:
    assert main(["analyze", "no-such-file.log"]) == EXIT_USAGE


def test_fail_on_high(repo_root: Path) -> None:
    code = main(
        [
            "analyze",
            str(repo_root / "sample_logs" / "web_access.log"),
            "--fail-on",
            "high",
        ]
    )
    assert code == EXIT_FINDINGS


def test_evaluate_command(repo_root: Path, capsys) -> None:
    code = main(["evaluate", str(repo_root / "data" / "labelled")])
    captured = capsys.readouterr()
    assert code == EXIT_OK
    assert "sqli" in captured.out
    assert "precision" in captured.out.lower() or "prec" in captured.out
