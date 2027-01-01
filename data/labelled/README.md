# Labelled sample

This directory holds a small, hand-labelled set used by `argus evaluate`.

- `events.jsonl` — one log line per row, with the event-rule ids that should fire.
- `sessions.jsonl` — short multi-line sessions used to score correlation rules such as SSH brute force.

The sample is synthetic. It is meant to catch regressions and to make precision and recall inspectable, not to stand in for a production benchmark.

## Larger public logs

[Loghub](https://github.com/logpai/loghub) publishes research log collections, including OpenSSH. Those files are **not** redistributed here.

If you use Loghub data, cite:

> Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu, Michael R. Lyu. Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics. IEEE International Symposium on Software Reliability Engineering (ISSRE), 2023.

Loghub's Apache set is an error log, not a combined access log. For access-log experiments, collect logs from your own servers or another corpus whose licence allows that use, then label a subset in the same JSONL shape.

Loghub licence note: datasets are released for research or academic work; follow the terms on the Loghub repository.
