from __future__ import annotations

from pathlib import Path

from argus.evaluate import evaluate_dataset


def test_labelled_sample_has_perfect_recall_on_core_rules(repo_root: Path, config, rules) -> None:
    scores = {score.rule_id: score for score in evaluate_dataset(repo_root / "data" / "labelled", config, rules)}
    for rule_id in (
        "sqli",
        "xss",
        "path_traversal",
        "scanner_ua",
        "ssh_failed_login",
        "ssh_brute_force",
        "ssh_success_after_bruteforce",
    ):
        assert scores[rule_id].false_negative == 0, rule_id
        assert scores[rule_id].recall == 1.0


def test_bruteforce_precision_on_sample(repo_root: Path, config, rules) -> None:
    scores = {score.rule_id: score for score in evaluate_dataset(repo_root / "data" / "labelled", config, rules)}
    assert scores["ssh_brute_force"].false_positive == 0
    assert scores["ssh_brute_force"].precision == 1.0
