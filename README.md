# Argus

Argus triages web access logs and SSH authentication logs for people who run their own servers. It parses Nginx/Apache combined logs and OpenSSH logs, matches YAML rules, groups related events from the same IP, and reports incidents in the terminal, JSON, or Markdown.

The part that is easy to skip in a detector is measurement. Argus ships a small labelled sample and prints precision and recall per rule.

Argus does **not** replace a WAF, tail logs in real time, or change firewall rules. Block-list output is a suggestion list.

## What it detects

| Rule | Log | What it looks for |
| --- | --- | --- |
| `sqli` | web | SQL injection after URL decoding, including comment obfuscation |
| `xss` | web | Script tags, `javascript:` URLs, and HTML event handlers |
| `path_traversal` | web | `../` sequences and sensitive Unix/Windows files |
| `sensitive_path` | web | Probes for `/.env`, `/.git`, `wp-config.php`, and similar paths |
| `recon_path` | web | Common CMS and admin paths such as `/wp-login.php` |
| `scanner_ua` | web | Scanner User-Agents such as sqlmap and Nikto |
| `ssh_failed_login` | auth | One failed SSH login (event only, not an incident) |
| `ssh_brute_force` | auth | N failed logins from one IP inside a sliding window |
| `ssh_success_after_bruteforce` | auth | A successful login after that burst |

Scanner User-Agent matches do not hide payload matches. A sqlmap request with `' OR '1'='1` is SQL injection **and** a scanner.

A single failed SSH login is not brute force. Ordinary `sudo` is not treated as privilege escalation. HTTP 401, 403, or 500 alone is not an attack.

## Quick start

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .

argus analyze sample_logs/web_access.log --blocklist
argus analyze sample_logs/auth.log --format markdown --blocklist -o reports/auth.md
argus evaluate data/labelled
```

Optional API:

```bash
pip install -e ".[api]"
argus serve
```

Docker:

```bash
docker build -t argus .
docker run --rm -v "$PWD/sample_logs:/logs:ro" argus analyze /logs/web_access.log
```

The image runs as a non-root user.

## Example output

```
Argus 0.1.0
Sources: sample_logs/web_access.log
Events: 19  parsed: 19  unparsed: 0  findings: 12  incidents (>=low): 4

Incidents
  HIGH     203.0.113.45       scanner_ua,sqli                        3 events  T1190,T1595.002  2026-08-24 10:16:05
           203.0.113.45: SQL injection, Scanner user agent (3 events)
  MEDIUM   198.51.100.12      recon_path,scanner_ua,sensitive_path   4 events  T1595,T1595.002  2026-08-24 10:17:12
           198.51.100.12: Application reconnaissance path, Scanner user agent, Sensitive path probe (4 events)
  HIGH     45.33.32.156       path_traversal                         3 events  T1083  2026-08-24 10:18:22
           45.33.32.156: Path traversal (3 events)
  HIGH     185.220.101.5      xss                                    2 events  T1059.007  2026-08-24 10:19:01
           185.220.101.5: Cross-site scripting (2 events)
```

On `sample_logs/auth.log`, six failed logins from `218.92.0.102` in ten seconds become one high incident. Two failures from `194.26.29.11`, and failures from `203.0.113.90` spaced twenty minutes apart, do not.

## Accuracy on the labelled sample

`argus evaluate data/labelled` on the committed sample:

| Rule | Level | Support | TP | FP | FN | Precision | Recall | F1 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `path_traversal` | event | 3 | 3 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| `recon_path` | event | 2 | 2 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| `scanner_ua` | event | 4 | 4 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| `sensitive_path` | event | 5 | 5 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| `sqli` | event | 8 | 8 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| `ssh_brute_force` | session | 2 | 2 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| `ssh_failed_login` | event | 3 | 3 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| `ssh_success_after_bruteforce` | session | 1 | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| `xss` | event | 4 | 4 | 1 | 0 | 0.80 | 1.00 | 0.89 |

The XSS false positive is `GET /docs/onerror=handler`. The event-handler pattern is intentionally broad and will also match documentation URLs that mention `onerror=`.

This sample is small and synthetic. It is a regression set, not a production benchmark. Scores will move on real traffic.

### Larger public logs

[Loghub](https://github.com/logpai/loghub) publishes research collections, including OpenSSH. Those files are not redistributed here. If you use them, cite:

> Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu, Michael R. Lyu. Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics. IEEE International Symposium on Software Reliability Engineering (ISSRE), 2023.

Loghub's Apache set is an error log, not a combined access log. Label a subset in the same JSONL shape as `data/labelled/` before scoring.

## CLI

```
argus analyze PATH [PATH ...] [--type auto|web|auth] [--config FILE] [--rules DIR]
               [--min-severity LEVEL] [--format text|json|markdown]
               [-o FILE] [--json FILE] [--markdown FILE]
               [--blocklist] [--allow IP-OR-CIDR] [--fail-on LEVEL] [--year YEAR]
argus evaluate [DATA_DIR]
argus rules
argus serve [--host HOST] [--port PORT]
```

Exit codes:

| Code | Meaning |
| ---: | --- |
| 0 | Success |
| 1 | `--fail-on` matched an incident |
| 2 | Usage or input error |
| 3 | Configuration or rules error |

## Configuration

Defaults live in the package and are mirrored in `config/argus.yaml`.

- `ssh_brute_force.threshold` and `window_seconds` control brute-force correlation.
- `allowlist` keeps addresses out of block-list suggestions. Detection still reports them.
- `disabled_rules` turns rules off, which is useful for `recon_path` on a WordPress host.
- Private and internal addresses never appear in block-list suggestions.

## Development

```bash
pip install -e ".[dev]"
ruff check src tests scripts
ruff format --check src tests scripts
mypy src/argus
pytest
argus evaluate data/labelled
```

See [docs/architecture.md](docs/architecture.md) for the pipeline and limits.

## License

MIT. See [LICENSE](LICENSE).
