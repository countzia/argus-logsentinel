#!/usr/bin/env python3
"""Score Argus rules on the labelled sample and print a Markdown table."""

from __future__ import annotations

import argparse
from pathlib import Path

from argus.evaluate import evaluate_dataset, macro_average, render_markdown_table


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "data_dir",
        nargs="?",
        type=Path,
        default=Path("data/labelled"),
    )
    args = parser.parse_args()
    scores = evaluate_dataset(args.data_dir)
    print(render_markdown_table(scores), end="")
    averages = macro_average(scores)
    precision = averages["precision"]
    recall = averages["recall"]
    prec_text = "n/a" if precision is None else f"{precision:.2f}"
    rec_text = "n/a" if recall is None else f"{recall:.2f}"
    print(f"\nMacro precision: {prec_text}")
    print(f"Macro recall: {rec_text}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
